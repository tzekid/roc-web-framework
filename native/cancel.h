#ifndef ROC_WEB_CANCEL_H
#define ROC_WEB_CANCEL_H

#include "rf.h"

#include <stddef.h>
#include <stdint.h>

#if defined(_MSC_VER)
#include <intrin.h>
#endif

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Lifetime-safe, cheap, refcounted native request-cancellation token.
 *
 * Design:
 * - Normal requests pay one small heap allocation and zero mutex locks on the
 *   happy path (create / ref / poll / unref use lock-free atomics only).
 * - Storage scopes (or other subsystems) may attach a single off-loop abort
 *   callback via rf_cancel_attach_hook(tok, fn, arg).
 * - Firing cancellation from the I/O event loop (rf_cancel_fire) is O(1) and
 *   NEVER blocks on SQLite rollback: if a hook is attached, the token is
 *   intrusively queued (zero heap allocation on cancel) onto a dedicated
 *   off-loop cancel worker thread independent of the handler worker pool.
 * - Callers that only need to poll cancellation (for example standalone builds
 *   of native/storage.c without linking cancel.c) may call the header-only
 *   rf_cancel_token_poll() helper with zero link-time dependency.
 */

typedef void (*rf_cancel_hook_fn)(uint64_t arg);

struct rf_cancel_token {
    uint32_t refs;
    uint32_t canceled;

    /* Protected by cancel runtime mutex; touched only when a hook is attached or fired. */
    rf_cancel_hook_fn hook_fn;
    uint64_t hook_arg;
    uint8_t hook_dispatched;
    uint8_t _pad[7];
    struct rf_cancel_token *work_next;
};

/* Header-only lock-free acquire load for zero-link-dependency polling. */
static inline int rf_cancel_token_poll(const rf_cancel_token *tok) {
    if (!tok) {
        return 0;
    }
#if defined(_MSC_VER)
    return _InterlockedCompareExchange(
               (volatile long *)&((rf_cancel_token *)tok)->canceled, 0, 0) != 0
               ? 1
               : 0;
#else
    return __atomic_load_n(&tok->canceled, __ATOMIC_ACQUIRE) != 0u ? 1 : 0;
#endif
}

/* Allocate a fresh refcounted token (refs = 1, canceled = 0). Returns NULL on OOM. */
rf_cancel_token *rf_cancel_create(void);

/* Retain a reference. Safe to call with NULL (returns NULL). */
rf_cancel_token *rf_cancel_ref(rf_cancel_token *tok);

/* Release a reference held by a value pointer. Safe to call with NULL. */
void rf_cancel_release(rf_cancel_token *tok);

/* Release a reference held in *slot and set *slot = NULL. Safe with NULL or *slot == NULL. */
void rf_cancel_unref(rf_cancel_token **slot);

/*
 * Mark token canceled (monotonic, idempotent) and asynchronously dispatch any
 * attached abort hook off the calling thread. Safe from any thread, including
 * the transport I/O event loop.
 */
void rf_cancel_fire(rf_cancel_token *tok);

/*
 * Attach an off-loop abort hook (fn, arg) to an active request token.
 * Returns 1 if attached (or if tok/fn is NULL), or 0 if the token is already
 * canceled (in which case the hook is NOT installed and the caller should abort
 * immediately).
 */
int rf_cancel_attach_hook(rf_cancel_token *tok, rf_cancel_hook_fn fn, uint64_t arg);

/*
 * Detach the hook previously registered with expected_arg if it has not already
 * been dispatched to the off-loop cancel worker. Safe to call with NULL.
 */
void rf_cancel_detach_hook(rf_cancel_token *tok, uint64_t expected_arg);

/* Install tok as the calling thread's current cancel token, returning the previous value. */
rf_cancel_token *rf_cancel_set_current(rf_cancel_token *tok);

/* Server runtime lifecycle hooks (called by transport job pool start/stop). */
void rf_cancel_runtime_acquire(void);
void rf_cancel_runtime_release(void);

/* Drain queued abort hooks and join the off-loop cancel worker thread (for tests/teardown). */
void rf_cancel_drain_and_stop(void);

#ifdef __cplusplus
}
#endif

#endif /* ROC_WEB_CANCEL_H */
