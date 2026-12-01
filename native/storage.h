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
 * Storage initializes lazily on first use from the ROC_WEB_DB environment
 * variable (defaulting to "roc_web.db" when unset or empty), using SQLite in
 * WAL mode with a mutex-protected single writer and a bounded pool of
 * read-only connections (ROC_WEB_DB_MAX_READERS, default 4, range 1..16).
 */
char *rf_storage(const char *operation, const char *json);

/* Release a response string returned by rf_storage(). */
void rf_storage_free(char *ptr);

/*
 * Close the writer and all pooled reader connections and reset lazy
 * initialization state. Thread-safe; waits for active readers to finish.
 */
void rf_storage_shutdown(void);

#ifdef __cplusplus
}
#endif

#endif
