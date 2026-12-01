#ifndef ROC_WEB_STORAGE_H
#define ROC_WEB_STORAGE_H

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
 * wait queues with deadlines, statement duration/row/byte caps, SQLite
 * single-statement authorizer enforcement, and collision-resistant SHA-256
 * idempotency digests.
 *
 * Configuration environment variables (read on lazy initialization):
 *   ROC_WEB_DB                   SQLite path or URI (default: "roc_web.db")
 *   ROC_WEB_DB_MAX_READERS       Bounded read connections (default: 4, 1..16)
 *   ROC_WEB_DB_MAX_READ_WAITERS  Max queued read waiters (default: 32, 0..1024)
 *   ROC_WEB_DB_READ_WAIT_MS      Read queue deadline ms (default: 5000)
 *   ROC_WEB_DB_MAX_WRITE_WAITERS Max queued write waiters (default: 32, 0..1024)
 *   ROC_WEB_DB_WRITE_WAIT_MS     Write queue deadline ms (default: 5000)
 *   ROC_WEB_DB_MAX_STMT_MS       Statement duration cap ms (default: 5000)
 *   ROC_WEB_DB_MAX_ROWS          Max rows per query/command (default: 10000)
 *   ROC_WEB_DB_MAX_RESULT_BYTES  Max JSON response bytes (default: 4194304)
 */
char *rf_storage(const char *operation, const char *json);

/* Release a response string returned by rf_storage(). */
void rf_storage_free(char *ptr);

/*
 * Close the writer and all pooled reader connections and reset lazy
 * initialization state. Thread-safe; waits for active readers/writer to finish.
 */
void rf_storage_shutdown(void);

#ifdef __cplusplus
}
#endif

#endif
