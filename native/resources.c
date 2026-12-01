#include "resources.h"
#include <stdarg.h>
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
  uint8_t cls = r->route_class;
  rf_response_free(r);
  memset(r, 0, sizeof(*r));
  r->route_class = cls;
  r->status = status;
}

#define RF_LOG_DEFAULT_CAP 256u
#define RF_LOG_MAX_CAP 4096u
#define RF_LOG_PATH_MAX 256u
#define RF_METHOD_COUNT 8u
#define RF_PROTOCOL_COUNT 5u
#define RF_ROUTE_COUNT 7u
#define RF_FILE_KIND_COUNT 2u
#define RF_FILE_OUTCOME_COUNT 8u

static const char *const method_labels[RF_METHOD_COUNT] = {
    "OTHER", "GET", "HEAD", "POST", "PUT", "DELETE", "PATCH", "OPTIONS"};
static const char *const protocol_labels[RF_PROTOCOL_COUNT] = {
    "unknown", "http/1.0", "http/1.1", "h2c", "h2"};
static const char *const route_labels[RF_ROUTE_COUNT] = {
    "app", "asset", "file", "stream", "metrics", "dev", "transport"};
static const char *const terminal_labels[3] = {"complete", "disconnect",
                                               "error"};
static const char *const file_kind_labels[RF_FILE_KIND_COUNT] = {"asset",
                                                                 "file"};
static const char *const file_outcome_labels[RF_FILE_OUTCOME_COUNT] = {
    "ok",       "partial", "not_modified", "not_found",
    "rejected", "shed",    "aborted",      "error"};

typedef struct {
  unsigned status;
  uint64_t bytes;
  uint64_t duration_ms;
  uint8_t method;
  uint8_t protocol;
  uint8_t route_class;
  uint8_t terminal;
  uint8_t has_path;
  uint16_t path_len;
  char path[RF_LOG_PATH_MAX + 1];
} log_entry;

typedef struct {
  uint64_t totals[6];
  uint64_t endings[3];
  uint64_t by_method[RF_METHOD_COUNT];
  uint64_t by_protocol[RF_PROTOCOL_COUNT];
  uint64_t by_route[RF_ROUTE_COUNT];
  uint64_t file_outcomes[RF_FILE_KIND_COUNT][RF_FILE_OUTCOME_COUNT];
  uint64_t file_bytes[RF_FILE_KIND_COUNT];
  uint64_t bytes_out;
  uint64_t dropped;
} obs_counters;

static uv_once_t locks_once = UV_ONCE_INIT;
static uv_once_t obs_once = UV_ONCE_INIT;
static uv_mutex_t counters_lock, log_lock;
static uv_cond_t log_ready;
static uv_thread_t log_tid;
static obs_counters obs_stats;
static log_entry *log_ring;
static unsigned log_cap, log_first, log_count;
static int log_enabled, log_include_path, log_started, log_stopping;

static size_t sanitize_access_path(const uint8_t *src, size_t len, char *dst,
                                   size_t cap) {
  if (!dst || cap == 0)
    return 0;
  dst[0] = '\0';
  if (!src || len == 0 || cap == 1)
    return 0;
  size_t cut = 0;
  while (cut < len && src[cut] != '?' && src[cut] != '#')
    cut++;
  const uint8_t *p = src;
  size_t n = cut;
  if (n == 0)
    return 0;
  if (p[0] != '/' && !(n == 1 && p[0] == '*')) {
    /* Absolute-form URI: strip scheme and authority (including userinfo). */
    size_t scheme = 0;
    int found = 0;
    while (scheme + 2 < n) {
      if (p[scheme] == ':' && p[scheme + 1] == '/' && p[scheme + 2] == '/') {
        found = 1;
        break;
      }
      scheme++;
    }
    if (!found)
      return 0;
    size_t after = scheme + 3;
    const uint8_t *slash =
        after < n ? memchr(p + after, '/', n - after) : NULL;
    if (!slash) {
      dst[0] = '/';
      dst[1] = '\0';
      return 1;
    }
    n -= (size_t)(slash - p);
    p = slash;
  }
  size_t limit = cap - 1;
  if (n > limit)
    n = limit;
  for (size_t i = 0; i < n; i++) {
    uint8_t c = p[i];
    dst[i] = (c >= 0x20u && c < 0x7fu) ? (char)c : '_';
  }
  dst[n] = '\0';
  return n;
}

static void write_log_entry(const log_entry *e) {
  char line[1024];
  const char *method =
      e->method < RF_METHOD_COUNT ? method_labels[e->method] : "OTHER";
  const char *proto =
      e->protocol < RF_PROTOCOL_COUNT ? protocol_labels[e->protocol] : "unknown";
  const char *route =
      e->route_class < RF_ROUTE_COUNT ? route_labels[e->route_class] : "app";
  const char *term = e->terminal < 3 ? terminal_labels[e->terminal] : "error";
  int head = snprintf(
      line, sizeof(line),
      "{\"method\":\"%s\",\"protocol\":\"%s\",\"route_class\":\"%s\","
      "\"status\":%u,\"representation_bytes\":%llu,\"duration_ms\":%llu,"
      "\"terminal\":\"%s\"",
      method, proto, route, e->status, (unsigned long long)e->bytes,
      (unsigned long long)e->duration_ms, term);
  if (head <= 0 || (size_t)head >= sizeof(line) - 4)
    return;
  size_t pos = (size_t)head;
  if (e->has_path) {
    static const char prefix[] = ",\"path\":\"";
    if (pos + sizeof(prefix) - 1 + 4 < sizeof(line)) {
      memcpy(line + pos, prefix, sizeof(prefix) - 1);
      pos += sizeof(prefix) - 1;
      for (size_t i = 0; i < e->path_len; i++) {
        char c = e->path[i];
        if (c == '"' || c == '\\') {
          if (pos + 2 >= sizeof(line) - 4)
            break;
          line[pos++] = '\\';
          line[pos++] = c;
        } else {
          if (pos + 1 >= sizeof(line) - 4)
            break;
          line[pos++] = c;
        }
      }
      line[pos++] = '"';
    }
  }
  line[pos++] = '}';
  line[pos++] = '\n';
  (void)fwrite(line, 1, pos, stderr);
}

static void log_thread(void *unused) {
  (void)unused;
  for (;;) {
    log_entry batch[16];
    unsigned n = 0;
    uv_mutex_lock(&log_lock);
    while (log_count == 0 && !log_stopping)
      uv_cond_wait(&log_ready, &log_lock);
    while (log_count > 0 && n < 16u) {
      batch[n++] = log_ring[log_first];
      log_first = (log_first + 1u) % log_cap;
      --log_count;
    }
    int done = (n == 0 && log_stopping);
    uv_mutex_unlock(&log_lock);
    if (done)
      break;
    for (unsigned i = 0; i < n; i++)
      write_log_entry(&batch[i]);
    fflush(stderr);
  }
  fflush(stderr);
}

static unsigned configured_queue_cap(void) {
  const char *raw = getenv("ROC_WEB_ACCESS_LOG_QUEUE");
  if (!raw || !*raw)
    return RF_LOG_DEFAULT_CAP;
  char *end = NULL;
  unsigned long val = strtoul(raw, &end, 10);
  if (*end || val < 1ul || val > (unsigned long)RF_LOG_MAX_CAP)
    return RF_LOG_DEFAULT_CAP;
  return (unsigned)val;
}

static void init_locks(void) {
  if (uv_mutex_init(&counters_lock) || uv_mutex_init(&log_lock) ||
      uv_cond_init(&log_ready))
    abort();
}

static void init_obs(void) {
  uv_once(&locks_once, init_locks);
  const char *enabled = getenv("ROC_WEB_ACCESS_LOG");
  if (enabled && strcmp(enabled, "1") == 0) {
    const char *path_opt = getenv("ROC_WEB_ACCESS_LOG_PATH");
    unsigned cap = configured_queue_cap();
    log_entry *ring = calloc(cap, sizeof(*ring));
    if (ring) {
      uv_mutex_lock(&log_lock);
      if (!log_stopping) {
        log_ring = ring;
        log_cap = cap;
        log_first = 0;
        log_count = 0;
        if (uv_thread_create(&log_tid, log_thread, NULL) == 0) {
          log_started = 1;
          log_enabled = 1;
          log_include_path = (path_opt && strcmp(path_opt, "1") == 0) ? 1 : 0;
        } else {
          free(log_ring);
          log_ring = NULL;
          log_cap = 0;
        }
      } else {
        free(ring);
      }
      uv_mutex_unlock(&log_lock);
    }
  }
}

unsigned rf_observe_flags(void) {
  uv_once(&locks_once, init_locks);
  uv_once(&obs_once, init_obs);
  return (log_enabled && log_include_path) ? RF_OBSERVE_INCLUDE_PATH : 0u;
}

void rf_observe_shutdown(void) {
  uv_once(&locks_once, init_locks);
  uv_mutex_lock(&log_lock);
  log_stopping = 1;
  int should_join = log_started;
  log_started = 0;
  uv_cond_signal(&log_ready);
  uv_mutex_unlock(&log_lock);
  if (should_join)
    uv_thread_join(&log_tid);
  uv_mutex_lock(&log_lock);
  free(log_ring);
  log_ring = NULL;
  log_cap = 0;
  log_first = 0;
  log_count = 0;
  uv_mutex_unlock(&log_lock);
}

static unsigned classify_file_outcome(unsigned status, unsigned terminal) {
  if (terminal == 1u)
    return 6u; /* aborted */
  if (terminal >= 2u)
    return 7u; /* error */
  switch (status) {
  case 200u:
    return 0u; /* ok */
  case 206u:
    return 1u; /* partial */
  case 304u:
    return 2u; /* not_modified */
  case 404u:
    return 3u; /* not_found */
  case 405u:
  case 406u:
  case 412u:
  case 416u:
    return 4u; /* rejected */
  case 503u:
    return 5u; /* shed */
  default:
    return 7u; /* error */
  }
}

void rf_observe_event(const rf_observation *ev) {
  if (!ev)
    return;
  uv_once(&locks_once, init_locks);
  uv_once(&obs_once, init_obs);
  uint8_t method =
      ev->method < RF_METHOD_COUNT ? ev->method : (uint8_t)RF_METHOD_OTHER;
  uint8_t proto = ev->protocol < RF_PROTOCOL_COUNT
                      ? ev->protocol
                      : (uint8_t)RF_PROTOCOL_UNKNOWN;
  uint8_t route = ev->route_class < RF_ROUTE_COUNT ? ev->route_class
                                                   : (uint8_t)RF_ROUTE_APP;
  uint8_t terminal = ev->terminal_code < 3u ? (uint8_t)ev->terminal_code : 2u;
  int lost = 0;
  if (log_enabled) {
    if (uv_mutex_trylock(&log_lock) == 0) {
      if (log_started && !log_stopping && log_ring && log_count < log_cap) {
        log_entry *slot = &log_ring[(log_first + log_count) % log_cap];
        slot->status = ev->status;
        slot->bytes = ev->representation_bytes;
        slot->duration_ms = ev->duration_ms;
        slot->method = method;
        slot->protocol = proto;
        slot->route_class = route;
        slot->terminal = terminal;
        if (log_include_path) {
          slot->has_path = 1;
          size_t plen = sanitize_access_path(ev->path.ptr, ev->path.len,
                                             slot->path, sizeof(slot->path));
          slot->path_len = (uint16_t)plen;
        } else {
          slot->has_path = 0;
          slot->path_len = 0;
          slot->path[0] = '\0';
        }
        ++log_count;
        uv_cond_signal(&log_ready);
      } else {
        lost = 1;
      }
      uv_mutex_unlock(&log_lock);
    } else {
      lost = 1;
    }
  }
  uv_mutex_lock(&counters_lock);
  ++obs_stats.totals[ev->status >= 100u && ev->status < 600u ? ev->status / 100u
                                                             : 0u];
  ++obs_stats.endings[terminal];
  ++obs_stats.by_method[method];
  ++obs_stats.by_protocol[proto];
  ++obs_stats.by_route[route];
  if (route == RF_ROUTE_ASSET || route == RF_ROUTE_FILE) {
    unsigned kind = route == RF_ROUTE_ASSET ? 0u : 1u;
    unsigned outcome = classify_file_outcome(ev->status, terminal);
    ++obs_stats.file_outcomes[kind][outcome];
    obs_stats.file_bytes[kind] += ev->representation_bytes;
  }
  obs_stats.bytes_out += ev->representation_bytes;
  obs_stats.dropped += (uint64_t)lost;
  uv_mutex_unlock(&counters_lock);
}

void rf_observe(unsigned status, uint64_t bytes, unsigned terminal) {
  rf_observation ev;
  memset(&ev, 0, sizeof(ev));
  ev.status = status;
  ev.terminal_code = terminal;
  ev.representation_bytes = bytes;
  ev.method = RF_METHOD_OTHER;
  ev.protocol = RF_PROTOCOL_UNKNOWN;
  ev.route_class = RF_ROUTE_APP;
  rf_observe_event(&ev);
}

static int appendf(char *buf, size_t cap, size_t *pos, const char *fmt, ...) {
  if (*pos >= cap)
    return 0;
  va_list ap;
  va_start(ap, fmt);
  int n = vsnprintf(buf + *pos, cap - *pos, fmt, ap);
  va_end(ap);
  if (n < 0 || (size_t)n >= cap - *pos)
    return 0;
  *pos += (size_t)n;
  return 1;
}

extern size_t rf_writer_metrics_format(char *, size_t);
extern size_t rf_transport_metrics_format(char *, size_t, uint8_t);
static void metrics(rf_response *r) {
  obs_counters snap;
  uv_once(&locks_once, init_locks);
  uv_once(&obs_once, init_obs);
  uv_mutex_lock(&counters_lock);
  snap = obs_stats;
  uv_mutex_unlock(&counters_lock);
  char out[8192];
  size_t n = 0;
  int ok = appendf(out, sizeof(out), &n, "# TYPE roc_web_responses counter\n");
  for (unsigned i = 0; ok && i < 6u; i++)
    ok = appendf(out, sizeof(out), &n,
                 "roc_web_responses_total{class=\"%uxx\"} %llu\n", i,
                 (unsigned long long)snap.totals[i]);
  ok = ok &&
       appendf(out, sizeof(out), &n, "# TYPE roc_web_terminations counter\n");
  for (unsigned i = 0; ok && i < 3u; i++)
    ok = appendf(out, sizeof(out), &n,
                 "roc_web_terminations_total{outcome=\"%s\"} %llu\n",
                 terminal_labels[i], (unsigned long long)snap.endings[i]);
  ok = ok &&
       appendf(out, sizeof(out), &n,
               "# TYPE roc_web_representation_bytes counter\n"
               "roc_web_representation_bytes_total %llu\n"
               "# TYPE roc_web_dropped_logs counter\n"
               "roc_web_dropped_logs_total %llu\n",
               (unsigned long long)snap.bytes_out,
               (unsigned long long)snap.dropped);
  ok = ok && appendf(out, sizeof(out), &n,
                     "# TYPE roc_web_requests_by_method counter\n");
  for (unsigned i = 0; ok && i < RF_METHOD_COUNT; i++)
    ok = appendf(out, sizeof(out), &n,
                 "roc_web_requests_by_method_total{method=\"%s\"} %llu\n",
                 method_labels[i], (unsigned long long)snap.by_method[i]);
  ok = ok && appendf(out, sizeof(out), &n,
                     "# TYPE roc_web_requests_by_protocol counter\n");
  for (unsigned i = 0; ok && i < RF_PROTOCOL_COUNT; i++)
    ok = appendf(out, sizeof(out), &n,
                 "roc_web_requests_by_protocol_total{protocol=\"%s\"} %llu\n",
                 protocol_labels[i], (unsigned long long)snap.by_protocol[i]);
  ok = ok && appendf(out, sizeof(out), &n,
                     "# TYPE roc_web_requests_by_route_class counter\n");
  for (unsigned i = 0; ok && i < RF_ROUTE_COUNT; i++)
    ok = appendf(
        out, sizeof(out), &n,
        "roc_web_requests_by_route_class_total{route_class=\"%s\"} %llu\n",
        route_labels[i], (unsigned long long)snap.by_route[i]);
  ok = ok &&
       appendf(out, sizeof(out), &n, "# TYPE roc_web_file_transfers counter\n");
  for (unsigned k = 0; ok && k < RF_FILE_KIND_COUNT; k++)
    for (unsigned o = 0; ok && o < RF_FILE_OUTCOME_COUNT; o++)
      ok = appendf(
          out, sizeof(out), &n,
          "roc_web_file_transfers_total{kind=\"%s\",outcome=\"%s\"} %llu\n",
          file_kind_labels[k], file_outcome_labels[o],
          (unsigned long long)snap.file_outcomes[k][o]);
  ok = ok && appendf(out, sizeof(out), &n,
                     "# TYPE roc_web_file_transfer_bytes counter\n");
  for (unsigned k = 0; ok && k < RF_FILE_KIND_COUNT; k++)
    ok = appendf(out, sizeof(out), &n,
                 "roc_web_file_transfer_bytes_total{kind=\"%s\"} %llu\n",
                 file_kind_labels[k], (unsigned long long)snap.file_bytes[k]);
  if (!ok) {
    rf_error_response(r, 500);
    return;
  }
  char writer_buf[4096];
  size_t wn = rf_writer_metrics_format(writer_buf, sizeof(writer_buf));
  if (wn >= sizeof(writer_buf)) {
    rf_error_response(r, 500);
    return;
  }
  size_t t_need = rf_transport_metrics_format(NULL, 0, 0);
  size_t t_cap = t_need + 512u;
  uint8_t *full = malloc(n + t_cap + wn + 7u);
  if (!full) {
    rf_error_response(r, 500);
    return;
  }
  memcpy(full, out, n);
  size_t tn = rf_transport_metrics_format((char *)(full + n), t_cap, 0);
  if (tn >= t_cap) {
    free(full);
    rf_error_response(r, 500);
    return;
  }
  if (wn > 0)
    memcpy(full + n + tn, writer_buf, wn);
  memcpy(full + n + tn + wn, "# EOF\n", 6);
  r->body = (rf_slice){full, n + tn + wn + 6u};
  r->status = 200;
  if (!rf_set_header(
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
    r->route_class = rf_name_is(path, "/_dev/metrics") ? RF_ROUTE_METRICS : RF_ROUTE_DEV;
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
    r->route_class = RF_ROUTE_METRICS;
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
    r->route_class = RF_ROUTE_ASSET;
    if (read_method(req))
      rf_asset(req, r, root, req->target.ptr + sizeof(prefix) - 1,
               n - (sizeof(prefix) - 1), 1);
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
  r->route_class = RF_ROUTE_FILE;
  const char *root = getenv("ROC_WEB_FILES");
  if (!root || !*root) {
    rf_error_response(r, 404);
    return;
  }
  rf_asset(req, r, root, path, n, 0);
}
