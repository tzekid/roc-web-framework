#include "resources.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <uv.h>
#ifdef RF_DEV_HOST
extern char *rf_inspect_database(void);
static const char inspector_html[] = {
#include "inspector.inc"
};
#endif

static int ascii_fold(int c) { return c >= 'A' && c <= 'Z' ? c + 32 : c; }
int rf_name_is(rf_slice field, const char *name) {
  size_t n = strlen(name);
  if (field.len != n)
    return 0;
  for (size_t i = 0; i < n; i++)
    if (ascii_fold(field.ptr[i]) != ascii_fold((unsigned char)name[i]))
      return 0;
  return 1;
}
const rf_slice *rf_header_value(const rf_header *h, size_t n,
                                const char *name) {
  for (size_t i = 0; i < n; i++)
    if (rf_name_is(h[i].name, name))
      return &h[i].value;
  return NULL;
}
static rf_slice dup_string(const char *s) {
  size_t n = strlen(s);
  uint8_t *copy = malloc(n + 1);
  if (copy)
    memcpy(copy, s, n + 1);
  return (rf_slice){copy, copy ? n : 0};
}
int rf_set_header(rf_response *r, const char *name, const char *value) {
  for (size_t i = 0; i < r->header_count; i++)
    if (rf_name_is(r->headers[i].name, name)) {
      rf_slice v = dup_string(value);
      if (!v.ptr)
        return 0;
      free((void *)r->headers[i].value.ptr);
      r->headers[i].value = v;
      return 1;
    }
  rf_slice k = dup_string(name), v = dup_string(value);
  if (!k.ptr || !v.ptr) {
    free((void *)k.ptr);
    free((void *)v.ptr);
    return 0;
  }
  rf_header *h = realloc(r->headers, (r->header_count + 1) * sizeof(*h));
  if (!h) {
    free((void *)k.ptr);
    free((void *)v.ptr);
    return 0;
  }
  r->headers = h;
  h[r->header_count++] = (rf_header){k, v};
  return 1;
}
void rf_remove_header(rf_response *r, const char *name) {
  size_t retained = 0;
  for (size_t i = 0; i < r->header_count; i++) {
    if (rf_name_is(r->headers[i].name, name)) {
      free((void *)r->headers[i].name.ptr);
      free((void *)r->headers[i].value.ptr);
    } else
      r->headers[retained++] = r->headers[i];
  }
  r->header_count = retained;
}
void rf_error_response(rf_response *r, unsigned status) {
  rf_response_free(r);
  memset(r, 0, sizeof(*r));
  r->status = status;
}

typedef struct {
  unsigned status, terminal;
  uint64_t bytes;
} entry;
static uv_once_t once = UV_ONCE_INIT;
static uv_mutex_t counters_lock, log_lock;
static uv_cond_t log_ready;
static uint64_t totals[6], endings[3], bytes_out, dropped;
static entry pending[256];
static unsigned first, count;
static int logging;
static void log_thread(void *unused) {
  (void)unused;
  for (;;) {
    uv_mutex_lock(&log_lock);
    while (count == 0)
      uv_cond_wait(&log_ready, &log_lock);
    entry e = pending[first];
    first = (first + 1) % 256;
    --count;
    uv_mutex_unlock(&log_lock);
    fprintf(stderr,
            "{\"status\":%u,\"representation_bytes\":%llu,\"terminal\":%u}\n",
            e.status, (unsigned long long)e.bytes, e.terminal);
  }
}
static void init(void) {
  if (uv_mutex_init(&counters_lock) || uv_mutex_init(&log_lock) ||
      uv_cond_init(&log_ready))
    abort();
  const char *enabled = getenv("ROC_WEB_ACCESS_LOG");
  if (enabled && strcmp(enabled, "1") == 0) {
    uv_thread_t thread;
    logging = uv_thread_create(&thread, log_thread, NULL) == 0;
    if (logging)
      uv_thread_detach(&thread);
  }
}
void rf_observe(unsigned status, uint64_t bytes, unsigned terminal) {
  uv_once(&once, init);
  int lost = 0;
  if (logging) {
    if (!uv_mutex_trylock(&log_lock)) {
      if (count < 256) {
        pending[(first + count) % 256] = (entry){status, terminal, bytes};
        ++count;
        uv_cond_signal(&log_ready);
      } else
        lost = 1;
      uv_mutex_unlock(&log_lock);
    } else
      lost = 1;
  }
  uv_mutex_lock(&counters_lock);
  ++totals[status >= 100 && status < 600 ? status / 100 : 0];
  ++endings[terminal < 3 ? terminal : 2];
  bytes_out += bytes;
  dropped += lost;
  uv_mutex_unlock(&counters_lock);
}
extern size_t rf_transport_metrics_format(uint8_t *, size_t, uint8_t);
static void metrics(rf_response *r) {
  uint64_t results[6], ends[3], bytes, lost;
  uv_once(&once, init);
  uv_mutex_lock(&counters_lock);
  memcpy(results, totals, sizeof(totals));
  memcpy(ends, endings, sizeof(endings));
  bytes = bytes_out;
  lost = dropped;
  uv_mutex_unlock(&counters_lock);
  char out[1800];
  size_t n = 0;
  n += (size_t)snprintf(out + n, sizeof(out) - n,
                        "# TYPE roc_web_responses counter\n");
  for (unsigned i = 0; i < 6; i++)
    n += (size_t)snprintf(out + n, sizeof(out) - n,
                          "roc_web_responses_total{class=\"%uxx\"} %llu\n", i,
                          (unsigned long long)results[i]);
  n += (size_t)snprintf(out + n, sizeof(out) - n,
                        "# TYPE roc_web_terminations counter\n");
  const char *labels[] = {"complete", "disconnect", "error"};
  for (unsigned i = 0; i < 3; i++)
    n += (size_t)snprintf(out + n, sizeof(out) - n,
                          "roc_web_terminations_total{outcome=\"%s\"} %llu\n",
                          labels[i], (unsigned long long)ends[i]);
  snprintf(out + n, sizeof(out) - n,
           "# TYPE roc_web_representation_bytes "
           "counter\nroc_web_representation_bytes_total %llu\n# TYPE "
           "roc_web_dropped_logs counter\nroc_web_dropped_logs_total %llu\n",
           (unsigned long long)bytes, (unsigned long long)lost);
  uint8_t transport[12288];
  size_t tn = rf_transport_metrics_format(transport, sizeof(transport), 0);
  size_t own = strlen(out);
  if (tn >= sizeof(transport)) {
    rf_error_response(r, 500);
    return;
  }
  uint8_t *full = malloc(own + tn + 6);
  if (!full) {
    rf_error_response(r, 500);
    return;
  }
  memcpy(full, out, own);
  memcpy(full + own, transport, tn);
  memcpy(full + own + tn, "# EOF\n", 6);
  r->body = (rf_slice){full, own + tn + 6};
  r->status = 200;
  if (!r->body.ptr ||
      !rf_set_header(
          r, "content-type",
          "application/openmetrics-text; version=1.0.0; charset=utf-8"))
    rf_error_response(r, 500);
}
static int read_method(const rf_request *req) {
  return rf_name_is(req->method, "GET") || rf_name_is(req->method, "HEAD");
}
int rf_public_request(const rf_request *req, rf_response *r) {
  const uint8_t *q = memchr(req->target.ptr, '?', req->target.len);
  size_t n = q ? (size_t)(q - req->target.ptr) : req->target.len;
#ifdef RF_DEV_HOST
  const rf_slice path = {req->target.ptr, n};
  if (rf_name_is(path, "/_dev") || rf_name_is(path, "/_dev/status") ||
      rf_name_is(path, "/_dev/data") || rf_name_is(path, "/_dev/metrics")) {
    memset(r, 0, sizeof(*r));
    r->status = 200;
    if (!read_method(req)) {
      r->status = 405;
      rf_set_header(r, "allow", "GET, HEAD");
      return 1;
    }
    if (rf_name_is(path, "/_dev/metrics")) {
      metrics(r);
      return 1;
    }
    if (rf_name_is(path, "/_dev/data")) {
      char *json = rf_inspect_database();
      if (!json) {
        rf_error_response(r, 500);
        return 1;
      }
      r->body = (rf_slice){(const uint8_t *)json, strlen(json)};
      rf_set_header(r, "content-type", "application/json");
    } else if (rf_name_is(path, "/_dev/status")) {
      const char *name = getenv("ROC_WEB_DEV_INFO");
      FILE *f = name ? fopen(name, "rb") : NULL;
      if (!f) {
        rf_error_response(r, 503);
        return 1;
      }
      size_t limit = 1024 * 1024;
      uint8_t *bytes = malloc(limit);
      if (!bytes) {
        fclose(f);
        rf_error_response(r, 500);
        return 1;
      }
      size_t used = fread(bytes, 1, limit, f);
      int failed = ferror(f) || used == limit;
      fclose(f);
      if (failed) {
        free(bytes);
        rf_error_response(r, 500);
        return 1;
      }
      r->body = (rf_slice){bytes, used};
      rf_set_header(r, "content-type", "application/json");
    } else {
      r->body = dup_string(inspector_html);
      rf_set_header(r, "content-type", "text/html; charset=utf-8");
    }
    rf_set_header(r, "cache-control", "no-store");
    return 1;
  }
#endif
  const char *m = getenv("ROC_WEB_METRICS");
  if (m && *m && strlen(m) == n && !memcmp(req->target.ptr, m, n)) {
    memset(r, 0, sizeof(*r));
    if (read_method(req))
      metrics(r);
    else {
      r->status = 405;
      rf_set_header(r, "allow", "GET, HEAD");
    }
    return 1;
  }
  const char *root = getenv("ROC_WEB_PUBLIC");
  const char prefix[] = "/assets/";
  if (root && *root && n >= sizeof(prefix) - 1 &&
      !memcmp(req->target.ptr, prefix, sizeof(prefix) - 1)) {
    memset(r, 0, sizeof(*r));
    r->status = 200;
    if (read_method(req))
      rf_asset(req, r, root, req->target.ptr + sizeof(prefix) - 1,
               n - (sizeof(prefix) - 1));
    else {
      r->status = 405;
      rf_set_header(r, "allow", "GET, HEAD");
    }
    return 1;
  }
  return 0;
}
void rf_private_file(const rf_request *req, rf_response *r, const uint8_t *path,
                     size_t n) {
  const char *root = getenv("ROC_WEB_FILES");
  if (!root || !*root) {
    rf_error_response(r, 404);
    return;
  }
  rf_asset(req, r, root, path, n);
}
