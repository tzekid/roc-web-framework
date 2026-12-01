#ifndef ROC_WEB_EFFECTS_H
#define ROC_WEB_EFFECTS_H

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Execute a bounded platform effect operation.
 *
 * Parameters:
 *   operation - NUL-terminated operation name (e.g. "http.request", "fs.read",
 *               "fs.stage_upload", "fs.range_download", "multipart.parse",
 *               "cmd.run", "tcp.exchange", "env.get", "path.resolve_rooted",
 *               "time.now").
 *   json      - NUL-terminated UTF-8 JSON object string carrying operation
 *               arguments. NULL or empty string is treated as "{}".
 *
 * Returns:
 *   A malloc-owned, NUL-terminated UTF-8 JSON string of the form:
 *     {"ok": <value>}
 *   or:
 *     {"error": "<code: detail>"}
 *   Returns NULL only on unrecoverable memory allocation failure.
 *   The caller owns the returned buffer and must release it with free().
 */
char *rf_effect(const char *operation, const char *json);

#ifdef __cplusplus
}
#endif

#endif /* ROC_WEB_EFFECTS_H */
