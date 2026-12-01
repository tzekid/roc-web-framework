#ifndef ROC_WEB_VIEWS_H
#define ROC_WEB_VIEWS_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Native template bytecode VM and development-only atomic sidecar engine.
 *
 * Host effect contract ("view.*"):
 *   char *rf_view(const char *operation, const char *json)
 *
 * Supported operations:
 *   - "view.register"       Register compiled default RFVW bytecode (base64)
 *                           for (view, digest).
 *   - "view.render"         Execute native bytecode VM for (view, entry,
 *                           digest, slots). Returns {"ok":{"html":...,"source":...,
 *                           "generation":...,"revision":...,"digest":...}}.
 *   - "view.reload"         Force dev-sidecar re-scan (no-op in production).
 *   - "view.status"         Return registered views, active source, generation,
 *                           revision, render/swap/reject counts, and last error.
 *   - "view.set_generation" Monotonically advance active code generation (dev).
 *
 * Always returns a malloc-owned, NUL-terminated UTF-8 JSON string of the form:
 *   {"ok": <value>}
 * or:
 *   {"error": "<code: detail>"}
 * Returns NULL only on unrecoverable allocation failure.
 * Caller owns the returned buffer and must release it with free() or
 * rf_view_free().
 *
 * Security & portability:
 *   - Portable C11 + libuv (macOS, Linux musl/glibc, native Windows x64).
 *   - Atomic sidecar loading from ROC_WEB_VIEW_DEV_DIR is strictly gated on
 *     RF_DEV_HOST (development host builds only). Production builds always
 *     execute embedded compiled default bytecode and ignore sidecar directories.
 *   - Sidecar updates require matching structural/contract SHA-256 digest,
 *     matching base_default_sha256, matching active generation epoch,
 *     monotonic revision, intact body SHA-256, and verified opcode/literal bounds.
 *   - Invalid, corrupt, mismatched, or stale sidecars are rejected cleanly
 *     while preserving the last good view.
 */
char *rf_view(const char *operation, const char *json);

/* Release a response string returned by rf_view(). */
void rf_view_free(char *ptr);

/* Release all registered views and internal locks. Safe to call at shutdown. */
void rf_view_shutdown(void);

/*
 * Register a single portable linked RFVW bytecode resource (raw binary bytes).
 * Returns 0 on success, non-zero on error (writing diagnostic into err_buf).
 */
int rf_view_register_resource(const uint8_t *bytecode,
                              size_t len,
                              char *err_buf,
                              size_t err_cap);

/*
 * Register a portable linked RFVB bundle containing multiple RFVW resources.
 * Returns 0 on success, non-zero on error (writing diagnostic into err_buf).
 */
int rf_view_register_bundle(const uint8_t *bundle,
                            size_t len,
                            char *err_buf,
                            size_t err_cap);

/*
 * Code generation epoch synchronization hooks (for native/generation.c).
 * Advancing the generation drops sidecar overrides from older generations
 * and prevents stale sidecars on disk from being loaded into newer code.
 */
uint64_t rf_view_current_generation(void);
uint64_t rf_view_advance_generation(void);
int rf_view_set_generation(uint64_t generation);

#ifdef __cplusplus
}
#endif

#endif /* ROC_WEB_VIEWS_H */
