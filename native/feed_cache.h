#ifndef ROC_WEB_FEED_CACHE_H
#define ROC_WEB_FEED_CACHE_H
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Validation bounds for shared feed cache lookup keys. */
#define RF_FEED_MAX_TOPIC_LEN 256u
#define RF_FEED_MAX_PROJECTION_LEN 256u
#define RF_FEED_MAX_EPOCH_LEN 256u
#define RF_FEED_MAX_LIMIT 65536LL

/*
 * Commit-aware, bounded, single-flight shared projection cache for explicitly
 * non-personal durable topic feeds.
 *
 * Every operation begins with "feed." and takes a UTF-8 JSON object payload.
 * Returns a malloc-owned UTF-8 JSON string that is always either:
 *   {"ok": <json-value>}
 * or:
 *   {"error": "<message>"}
 *
 * Release returned strings with free() or rf_feed_free().
 *
 * Portable across macOS, Linux, and native Windows x64 (uses libuv for
 * threading, condition variables, monotonic clocks, and env parsing).
 *
 * Operations:
 *   feed.lookup      Look up (topic, projection, epoch, after_revision, limit).
 *                    On miss, elects one single-flight leader and returns a
 *                    ticket + (commit_gen, invalidation_gen) snapshot; concurrent
 *                    followers wait briefly for the leader's store.
 *   feed.store       Store a projected batch under a leader ticket if the
 *                    invalidation_gen has not advanced, waking followers.
 *   feed.cancel      Abort a leader ticket on error and wake waiting followers.
 *   feed.stats       Return cache hit/miss/eviction/memory/generation counters.
 *   feed.invalidate  Flush all cached entries and advance invalidation_gen.
 *
 * Configuration environment variables (read on lazy initialization):
 *   ROC_WEB_FEED_CACHE_MAX_ENTRIES      Default 512 (16..16384)
 *   ROC_WEB_FEED_CACHE_MAX_BYTES        Default 4194304 (65536..67108864)
 *   ROC_WEB_FEED_CACHE_MAX_ENTRY_BYTES  Default 262144 (1024..4194304)
 *   ROC_WEB_FEED_CACHE_MAX_INFLIGHT     Default 64 (1..1024)
 *   ROC_WEB_FEED_CACHE_WAIT_MS          Default 250 (1..5000)
 */
char *rf_feed_call(const char *operation, const char *json);
char *rf_feed_call_scoped(uint64_t generation, const char *operation, const char *json);

/*
 * Borrowed view of a cached feed projection entry passed synchronously to
 * rf_feed_hit_copy_fn while the cache mutex is held. Pointers are valid ONLY
 * for the duration of the callback; the callback must perform only a short,
 * non-reentrant copy into caller-owned storage and must never invoke Roc
 * application code or re-enter the feed cache.
 */
typedef struct {
    const char *status;
    size_t status_len;
    const char *event;
    size_t event_len;
    const char *next_epoch;
    size_t next_epoch_len;
    const char *data;
    size_t data_len;
    int64_t next_revision;
    uint8_t has_events;
    uint8_t has_more;
} rf_feed_hit_view;

typedef int (*rf_feed_hit_copy_fn)(const rf_feed_hit_view *view, void *ctx);

/*
 * Direct typed fast-path lookup for an existing valid cached projection.
 * Validates all key fields and bounds before locking. On a valid hit, invokes
 * copy_fn synchronously under the cache mutex with the canonical raw entry
 * fields and effective has_more (true if stored has_more or commit_gen
 * advanced), updates LRU and hit counters when copy_fn returns non-zero, and
 * returns 1.
 *
 * Returns 0 on invalid key, cache miss, invalidated/stale entry, or if copy_fn
 * returns 0. Never waits on single-flight leaders and never increments miss
 * counters so the caller can fall back directly to the single-flight path.
 */
int rf_feed_hit_scoped(uint64_t generation,
                       const char *topic, size_t topic_len,
                       const char *projection, size_t projection_len,
                       const char *epoch, size_t epoch_len,
                       int64_t after_revision,
                       int64_t limit,
                       rf_feed_hit_copy_fn copy_fn,
                       void *copy_ctx);

/* Release a response string returned by rf_feed_call(). */
void rf_feed_free(char *ptr);

/*
 * Advance commit generation after an append-only durable write commits
 * (db.command, db.ingest, db.exec, write db.tx_commit). Must be called
 * BEFORE rf_notify_commit() so woken streams never observe stale empty-wait
 * entries. Immutable non-empty "ok" batches remain cached and are served with
 * has_more=true so lagging streams advance without re-querying old revisions.
 */
void rf_feed_on_commit(void);

/*
 * Advance both invalidation_gen and commit_gen and immediately evict all
 * cached entries. Must be called BEFORE rf_notify_commit() after db.restore
 * or db.prune_events so gap and reset transitions are always observed cleanly.
 */
void rf_feed_invalidate(void);

/* Release all cache memory and synchronization state at process shutdown. */
void rf_feed_shutdown(void);

#ifdef __cplusplus
}
#endif

#endif
