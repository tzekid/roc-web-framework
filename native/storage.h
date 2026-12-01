#ifndef ROC_WEB_STORAGE_H
#define ROC_WEB_STORAGE_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Execute a storage operation prefixed with "db." using a JSON object payload.
 * Returns a malloc-owned UTF-8 JSON string that is always either:
 *   {"ok": <json-value>}
 * or:
 *   {"error": "<message>"}
 *
 * The caller owns the returned pointer and must release it with free() or
 * rf_storage_free().
 *
 * Portable across macOS, Linux, and native Windows x64 (uses libuv for
 * threading, condition variables, clocks, CSPRNG, and UTF-8 filesystem ops).
 *
 * Lazily initializes SQLite from ROC_WEB_DB (default "roc_web.db") in WAL mode
 * with a single writer, a bounded read-only connection pool, bounded read/write
 * wait queues with deadlines, request-scoped interactive read/write transaction
 * leases, statement duration/row/byte caps, SQLite single-statement authorizer
 * enforcement, and collision-resistant SHA-256 idempotency digests.
 *
 * Configuration environment variables (read on lazy initialization):
 *   ROC_WEB_DB                   SQLite path or URI (default: "roc_web.db")
 *   ROC_WEB_DB_SYNCHRONOUS       WAL durability: FULL (default) or NORMAL
 *   ROC_WEB_DB_MAX_READERS       Bounded read connections (default: 4, 1..16)
 *   ROC_WEB_DB_MAX_READ_WAITERS  Max queued read waiters (default: 32, 0..1024)
 *   ROC_WEB_DB_READ_WAIT_MS      Read queue deadline ms (default: 5000)
 *   ROC_WEB_DB_MAX_WRITE_WAITERS Max queued write waiters (default: 32, 0..1024)
 *   ROC_WEB_DB_WRITE_WAIT_MS     Write queue deadline ms (default: 5000)
 *   ROC_WEB_DB_MAX_LEASE_MS      Max interactive tx lease duration ms (default: 5000)
 *   ROC_WEB_DB_STMT_CACHE_SIZE   Per-connection prepared stmt cache (default: 64, 0..256)
 *   ROC_WEB_DB_MAX_STMT_MS       Statement duration cap ms (default: 5000)
 *   ROC_WEB_DB_MAX_ROWS          Max rows per query/command (default: 10000)
 *   ROC_WEB_DB_MAX_RESULT_BYTES  Max JSON response bytes (default: 4194304)
 */
char *rf_storage(const char *operation, const char *json);

#define RF_STORAGE_COMMAND_GROUP_MAX 8u
enum { RF_GROUP_UNAVAILABLE, RF_GROUP_COMMITTED, RF_GROUP_FAILED };
/* UNAVAILABLE: no member committed and no COMMIT was attempted. Run serially.
 * Other outcomes resolve the entire list. Never resubmit on a commit error. */
int rf_storage_command_group(const char *const *payloads, char **results, unsigned count);

/* Release a response returned by either storage entry point. */
void rf_storage_free(char *ptr);

/*
 * Request-scope lifecycle hooks for interactive transaction leases.
 *
 * Call rf_storage_scope_enter(generation_id) upon entering a request, stream
 * step, init, or shutdown callback and pair it with rf_storage_scope_leave(id)
 * before returning. Any unclosed read or write transaction lease opened inside
 * the scope is automatically rolled back and released on scope leave.
 */
uint64_t rf_storage_scope_enter(uint64_t generation_id);
void rf_storage_scope_leave(uint64_t scope_id);
/* Cancel leases from a different thread while the owner retains its scope. */
void rf_storage_abort_scope(uint64_t scope_id);

/*
 * Force-rollback and release any active transaction leases belonging to
 * generation_id.
 */
void rf_storage_abort_generation(uint64_t generation_id);

/*
 * Returns 0 if the calling request scope holds no active transaction lease,
 * 1 if it holds a read lease, or 2 if it holds a write lease.
 */
int rf_storage_scope_has_lease(void);

/*
 * Close the writer and all pooled reader connections and reset lazy
 * initialization state. Thread-safe; rolls back any open interactive leases
 * and waits for active readers/writer to finish.
 */
void rf_storage_shutdown(void);

#ifdef __cplusplus
}
#endif

#endif
