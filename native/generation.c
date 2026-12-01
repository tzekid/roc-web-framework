#include "views.h"
#include "feed_cache.h"
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <uv.h>
/* Generations are pinned by every active request and stream. Only the
 * development executable loads modules. Production keeps its single statically
 * linked app. */
typedef struct generation {
  size_t refs;
  void *state;
  uv_lib_t library;
  int dynamic;
  void *symbols[9];
} generation;

extern void *rf_create_app(void **symbols);
extern void rf_destroy_app(void *app);
extern int rf_app_start_jobs(void *app);
extern void rf_app_stop_jobs(void *app);
extern void rf_jobs_reset_drain(void);
static generation *current;
static uv_mutex_t mutex, reload_mutex;
#ifdef RF_DEV_HOST
static char last[4096];
#endif

static generation *create(uv_lib_t *lib) {
  generation *g = calloc(1, sizeof(*g));
  if (!g)
    return NULL;
  if (lib) {
    g->library = *lib;
    g->dynamic = 1;
    const char *names[] = {"rf_roc_init",          "rf_roc_respond",
                           "rf_roc_shutdown",      "rf_roc_advance",
                           "rf_roc_drop_source",   "rf_roc_transform",
                           "rf_roc_drop_transform", "rf_roc_run_job",
                           "rf_roc_drop_job"};
    for (unsigned i = 0; i < 9; i++)
      if (uv_dlsym(lib, names[i], &g->symbols[i])) {
        free(g);
        return NULL;
      }
  }
  g->state = rf_create_app(lib ? g->symbols : NULL);
  if (!g->state) {
    free(g);
    return NULL;
  }
  g->refs = 1;
  return g;
}
int rf_generation_start(void) {
  if (uv_mutex_init(&mutex))
    return 1;
  if (uv_mutex_init(&reload_mutex)) {
    uv_mutex_destroy(&mutex);
    return 1;
  }
  rf_jobs_reset_drain();
  current = create(NULL);
  if (!current) {
    uv_mutex_destroy(&reload_mutex);
    uv_mutex_destroy(&mutex);
    return 1;
  }
  return 0;
}
void rf_generation_ref(generation *g) {
  uv_mutex_lock(&mutex);
  g->refs++;
  uv_mutex_unlock(&mutex);
}
void rf_generation_unref(generation *g) {
  if (!g)
    return;
  uv_mutex_lock(&mutex);
  int done = --g->refs == 0;
  uv_mutex_unlock(&mutex);
  if (done) {
    rf_destroy_app(g->state);
    if (g->dynamic)
      uv_dlclose(&g->library);
    free(g);
  }
}
int rf_generation_start_jobs(void) {
  uv_mutex_lock(&mutex);
  generation *g = current;
  if (g)
    g->refs++;
  uv_mutex_unlock(&mutex);
  if (!g)
    return 0;
  int rc = rf_app_start_jobs(g->state);
  rf_generation_unref(g);
  return rc;
}
static void poll_generation(void) {
#ifdef RF_DEV_HOST
  const char *manifest = getenv("ROC_WEB_DEV_MANIFEST");
  if (!manifest || !*manifest || uv_mutex_trylock(&reload_mutex))
    return;
  FILE *f = fopen(manifest, "rb");
  if (!f) {
    uv_mutex_unlock(&reload_mutex);
    return;
  }
  char abi[100], path[4096], generation_text[32];
  int ok = fgets(abi, sizeof(abi), f) && fgets(path, sizeof(path), f) &&
           fgets(generation_text, sizeof(generation_text), f);
  fclose(f);
  if (ok) {
    path[strcspn(path, "\r\n")] = 0;
    abi[strcspn(abi, "\r\n")] = 0;
    if (!strcmp(abi, RF_DEV_ABI) && *path && strcmp(last, path)) {
      strcpy(last, path);
      uv_lib_t library;
      if (uv_dlopen(path, &library)) {
        fprintf(stderr, "reload: %s\n", uv_dlerror(&library));
        uv_dlclose(&library);
      } else {
        generation *g = create(&library);
        if (g) {
          uv_mutex_lock(&mutex);
          generation *old = current;
          if (!old) {
            uv_mutex_unlock(&mutex);
            rf_generation_unref(g);
            uv_mutex_unlock(&reload_mutex);
            return;
          }
          rf_feed_invalidate();
          current = g;
          g->refs++;
          char payload[96];
          snprintf(payload, sizeof(payload), "{\"generation\":%llu}",
                   strtoull(generation_text, NULL, 10));
          char *view_ack = rf_view("view.set_generation", payload);
          rf_view_free(view_ack);
          uv_mutex_unlock(&mutex);
          rf_app_stop_jobs(old->state);
          rf_generation_unref(old);
          if (rf_app_start_jobs(g->state) != 0)
            fprintf(stderr, "reload: failed to start background jobs\n");
          rf_generation_unref(g);
        } else {
          fprintf(stderr, "reload: incompatible module or failed init\n");
          uv_dlclose(&library);
        }
      }
    }
  }
  uv_mutex_unlock(&reload_mutex);
#endif
}
generation *rf_generation_acquire(void) {
  poll_generation();
  uv_mutex_lock(&mutex);
  generation *g = current;
  if (g)
    g->refs++;
  uv_mutex_unlock(&mutex);
  return g;
}
void *rf_generation_state(generation *g) { return g->state; }
void rf_generation_stop(void) {
  uv_mutex_lock(&mutex);
  generation *g = current;
  current = NULL;
  uv_mutex_unlock(&mutex);
  if (g) {
    rf_app_stop_jobs(g->state);
    rf_generation_unref(g);
  }
  uv_mutex_destroy(&reload_mutex);
  uv_mutex_destroy(&mutex);
}
