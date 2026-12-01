#include "cancel.h"

#include <stdbool.h>
#include <stdlib.h>
#include <uv.h>

#if defined(_MSC_VER)
static inline uint32_t rf_atomic_load_u32(const volatile uint32_t *p) {
    return (uint32_t)_InterlockedCompareExchange((volatile long *)p, 0, 0);
}
static inline uint32_t rf_atomic_xchg_u32(volatile uint32_t *p, uint32_t val) {
    return (uint32_t)_InterlockedExchange((volatile long *)p, (long)val);
}
static inline uint32_t rf_atomic_inc_u32(volatile uint32_t *p) {
    return (uint32_t)_InterlockedIncrement((volatile long *)p);
}
static inline uint32_t rf_atomic_dec_u32(volatile uint32_t *p) {
    return (uint32_t)_InterlockedDecrement((volatile long *)p);
}
#else
static inline uint32_t rf_atomic_load_u32(const uint32_t *p) {
    return __atomic_load_n(p, __ATOMIC_ACQUIRE);
}
static inline uint32_t rf_atomic_xchg_u32(uint32_t *p, uint32_t val) {
    return __atomic_exchange_n(p, val, __ATOMIC_ACQ_REL);
}
static inline uint32_t rf_atomic_inc_u32(uint32_t *p) {
    return __atomic_add_fetch(p, 1u, __ATOMIC_ACQ_REL);
}
static inline uint32_t rf_atomic_dec_u32(uint32_t *p) {
    return __atomic_sub_fetch(p, 1u, __ATOMIC_ACQ_REL);
}
#endif

static uv_once_t g_cancel_once = UV_ONCE_INIT;

static struct {
    uv_mutex_t mu;
    uv_cond_t cond;
    uv_cond_t join_cond;
    uv_key_t tls_key;
    uv_thread_t thread;
    bool thread_running;
    bool stopping;
    bool joining;
    unsigned active_servers;
    rf_cancel_token *work_head;
    rf_cancel_token *work_tail;
} g_cancel;

static void rf_cancel_init_once(void) {
    if (uv_mutex_init(&g_cancel.mu) != 0 ||
        uv_cond_init(&g_cancel.cond) != 0 ||
        uv_cond_init(&g_cancel.join_cond) != 0 ||
        uv_key_create(&g_cancel.tls_key) != 0) {
        abort();
    }
}

static void rf_cancel_ensure_init(void) {
    uv_once(&g_cancel_once, rf_cancel_init_once);
}

static void rf_cancel_worker_main(void *arg) {
    (void)arg;
    uv_mutex_lock(&g_cancel.mu);
    for (;;) {
        while (!g_cancel.work_head && !g_cancel.stopping) {
            uv_cond_wait(&g_cancel.cond, &g_cancel.mu);
        }
        if (!g_cancel.work_head && g_cancel.stopping) {
            uv_mutex_unlock(&g_cancel.mu);
            return;
        }
        rf_cancel_token *tok = g_cancel.work_head;
        g_cancel.work_head = tok->work_next;
        if (!g_cancel.work_head) {
            g_cancel.work_tail = NULL;
        }
        tok->work_next = NULL;

        rf_cancel_hook_fn fn = tok->hook_fn;
        uint64_t hook_arg = tok->hook_arg;
        tok->hook_fn = NULL;
        tok->hook_arg = 0;
        uv_mutex_unlock(&g_cancel.mu);

        if (fn) {
            fn(hook_arg);
        }
        rf_cancel_release(tok);

        uv_mutex_lock(&g_cancel.mu);
    }
}

static bool rf_cancel_ensure_worker_locked(void) {
    if (g_cancel.thread_running) {
        return true;
    }
    if (g_cancel.stopping || g_cancel.joining) {
        return false;
    }
    if (uv_thread_create(&g_cancel.thread, rf_cancel_worker_main, NULL) != 0) {
        return false;
    }
    g_cancel.thread_running = true;
    return true;
}

rf_cancel_token *rf_cancel_create(void) {
    rf_cancel_token *tok = (rf_cancel_token *)calloc(1, sizeof(rf_cancel_token));
    if (!tok) {
        return NULL;
    }
    tok->refs = 1u;
    return tok;
}

rf_cancel_token *rf_cancel_ref(rf_cancel_token *tok) {
    if (!tok) {
        return NULL;
    }
    (void)rf_atomic_inc_u32(&tok->refs);
    return tok;
}

void rf_cancel_release(rf_cancel_token *tok) {
    if (!tok) {
        return;
    }
    if (rf_atomic_dec_u32(&tok->refs) == 0u) {
        free(tok);
    }
}

void rf_cancel_unref(rf_cancel_token **slot) {
    if (!slot || !*slot) {
        return;
    }
    rf_cancel_token *tok = *slot;
    *slot = NULL;
    rf_cancel_release(tok);
}

int rf_cancel_is_canceled(const rf_cancel_token *tok) {
    return rf_cancel_token_poll(tok);
}

void rf_cancel_fire(rf_cancel_token *tok) {
    if (!tok) {
        return;
    }
    if (rf_atomic_xchg_u32(&tok->canceled, 1u) != 0u) {
        return;
    }

    rf_cancel_ensure_init();
    rf_cancel_hook_fn fallback_fn = NULL;
    uint64_t fallback_arg = 0;

    uv_mutex_lock(&g_cancel.mu);
    if (tok->hook_fn && !tok->hook_dispatched) {
        tok->hook_dispatched = 1u;
        if (rf_cancel_ensure_worker_locked()) {
            (void)rf_atomic_inc_u32(&tok->refs);
            tok->work_next = NULL;
            if (g_cancel.work_tail) {
                g_cancel.work_tail->work_next = tok;
            } else {
                g_cancel.work_head = tok;
            }
            g_cancel.work_tail = tok;
            uv_cond_signal(&g_cancel.cond);
        } else {
            /* Only reachable if worker creation fails or runtime is actively joining. */
            fallback_fn = tok->hook_fn;
            fallback_arg = tok->hook_arg;
            tok->hook_fn = NULL;
            tok->hook_arg = 0;
        }
    }
    uv_mutex_unlock(&g_cancel.mu);

    if (fallback_fn) {
        fallback_fn(fallback_arg);
    }
}

int rf_cancel_attach_hook(rf_cancel_token *tok, rf_cancel_hook_fn fn, uint64_t arg) {
    if (!tok || !fn) {
        return 1;
    }
    rf_cancel_ensure_init();
    uv_mutex_lock(&g_cancel.mu);
    if (rf_atomic_load_u32(&tok->canceled) != 0u || tok->hook_dispatched) {
        uv_mutex_unlock(&g_cancel.mu);
        return 0;
    }
    tok->hook_fn = fn;
    tok->hook_arg = arg;
    uv_mutex_unlock(&g_cancel.mu);
    return 1;
}

void rf_cancel_detach_hook(rf_cancel_token *tok, uint64_t expected_arg) {
    if (!tok) {
        return;
    }
    rf_cancel_ensure_init();
    uv_mutex_lock(&g_cancel.mu);
    if (!tok->hook_dispatched && tok->hook_arg == expected_arg) {
        tok->hook_fn = NULL;
        tok->hook_arg = 0;
    }
    uv_mutex_unlock(&g_cancel.mu);
}

rf_cancel_token *rf_cancel_current(void) {
    rf_cancel_ensure_init();
    return (rf_cancel_token *)uv_key_get(&g_cancel.tls_key);
}

rf_cancel_token *rf_cancel_set_current(rf_cancel_token *tok) {
    rf_cancel_ensure_init();
    rf_cancel_token *prev = (rf_cancel_token *)uv_key_get(&g_cancel.tls_key);
    uv_key_set(&g_cancel.tls_key, tok);
    return prev;
}

void rf_cancel_runtime_acquire(void) {
    rf_cancel_ensure_init();
    uv_mutex_lock(&g_cancel.mu);
    while (g_cancel.joining) {
        uv_cond_wait(&g_cancel.join_cond, &g_cancel.mu);
    }
    g_cancel.active_servers++;
    (void)rf_cancel_ensure_worker_locked();
    uv_mutex_unlock(&g_cancel.mu);
}

static void rf_cancel_stop_worker_locked(void) {
    if (!g_cancel.thread_running) {
        return;
    }
    g_cancel.stopping = true;
    g_cancel.joining = true;
    uv_thread_t thr = g_cancel.thread;
    uv_cond_broadcast(&g_cancel.cond);
    uv_mutex_unlock(&g_cancel.mu);

    uv_thread_join(&thr);

    uv_mutex_lock(&g_cancel.mu);
    g_cancel.thread_running = false;
    g_cancel.stopping = false;
    g_cancel.joining = false;
    uv_cond_broadcast(&g_cancel.join_cond);
}

void rf_cancel_runtime_release(void) {
    rf_cancel_ensure_init();
    uv_mutex_lock(&g_cancel.mu);
    while (g_cancel.joining) {
        uv_cond_wait(&g_cancel.join_cond, &g_cancel.mu);
    }
    if (g_cancel.active_servers > 0u) {
        g_cancel.active_servers--;
    }
    if (g_cancel.active_servers == 0u) {
        rf_cancel_stop_worker_locked();
    }
    uv_mutex_unlock(&g_cancel.mu);
}

void rf_cancel_drain_and_stop(void) {
    rf_cancel_ensure_init();
    uv_mutex_lock(&g_cancel.mu);
    while (g_cancel.joining) {
        uv_cond_wait(&g_cancel.join_cond, &g_cancel.mu);
    }
    if (g_cancel.active_servers == 0u) {
        rf_cancel_stop_worker_locked();
    }
    uv_mutex_unlock(&g_cancel.mu);
}
