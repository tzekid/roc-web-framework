#include "storage.h"
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <uv.h>

/* Callers retain the operation and JSON until the job retires. A caller can
 * withdraw queued work at its deadline. A started write resolves exactly once.
 */
extern int rf_http_writer_wait_begin(void);
extern void rf_http_writer_wait_end(void);

typedef struct write_job {
  const char *op, *json;
  char *result;
  int started, done;
  uint64_t enqueued;
  struct write_job *next;
  uv_cond_t wake;
} write_job;
typedef struct {
  write_job *first, *last;
  unsigned count, peak;
  uint64_t completed, rejected, wait_max_ns, work_max_ns, wait_ns, work_ns;
} queue;
static struct {
  uv_mutex_t lock;
  uv_cond_t ready;
  uv_thread_t worker;
  queue urgent, batch;
  unsigned streak;
  unsigned borrowed_workers;
  int running, stop;
} lane;
static uv_once_t once = UV_ONCE_INIT, locks = UV_ONCE_INIT;
static char *rejected(void) {
  const char msg[] =
      "{\"error\":\"writer_busy: bounded writer queue is unavailable\"}";
  char *r = malloc(sizeof(msg));
  if (r)
    memcpy(r, msg, sizeof(msg));
  return r;
}
static void remove_job(queue *q, write_job *job) {
  write_job *before = NULL, *cur = q->first;
  while (cur && cur != job) {
    before = cur;
    cur = cur->next;
  }
  if (!cur)
    return;
  if (before)
    before->next = cur->next;
  else
    q->first = cur->next;
  if (q->last == cur)
    q->last = before;
  q->count--;
  cur->next = NULL;
}
static void writer(void *unused) {
  (void)unused;
  uv_mutex_lock(&lane.lock);
  for (;;) {
    while (!lane.stop && !lane.urgent.first && !lane.batch.first)
      uv_cond_wait(&lane.ready, &lane.lock);
    if (lane.stop && !lane.urgent.first && !lane.batch.first)
      break;
    queue *q = &lane.urgent;
    if (lane.batch.first && (!lane.urgent.first || lane.streak >= 4)) {
      q = &lane.batch;
      lane.streak = 0;
    } else if (lane.streak < 4)
      lane.streak++;
    write_job *job = q->first;
    remove_job(q, job);
    job->started = 1;
    uint64_t begin = uv_hrtime(), wait = begin - job->enqueued;
    q->wait_ns += wait;
    if (wait > q->wait_max_ns)
      q->wait_max_ns = wait;
    uv_mutex_unlock(&lane.lock);
    char *answer = rf_storage(job->op, job->json);
    uv_mutex_lock(&lane.lock);
    uint64_t work = uv_hrtime() - begin;
    q->completed++;
    q->work_ns += work;
    if (work > q->work_max_ns)
      q->work_max_ns = work;
    job->result = answer;
    job->done = 1;
    uv_cond_signal(&job->wake);
  }
  uv_mutex_unlock(&lane.lock);
}
static void init_locks(void) {
  if (uv_mutex_init(&lane.lock) || uv_cond_init(&lane.ready))
    abort();
}
static void start(void) {
  uv_once(&locks, init_locks);
  lane.running = uv_thread_create(&lane.worker, writer, NULL) == 0;
}
static int is_write(const char *op) {
  const char *ops[] = {"db.command", "db.ingest",       "db.exec",
                       "db.migrate", "db.prune_events", "db.restore",
                       "db.backup"};
  for (size_t i = 0; i < sizeof(ops) / sizeof(ops[0]); i++)
    if (!strcmp(ops[i], op))
      return 1;
  return 0;
}
char *rf_data_call(const char *op, const char *json) {
  if (!is_write(op))
    return rf_storage(op, json);
  uv_once(&once, start);
  int background = !strcmp(op, "db.ingest");
  write_job job = {.op = background ? "db.command" : op, .json = json};
  if (uv_cond_init(&job.wake))
    return rejected();
  uv_mutex_lock(&lane.lock);
  queue *q = background ? &lane.batch : &lane.urgent;
  if (lane.running && !lane.stop && lane.urgent.count + lane.batch.count < 64 &&
      (!background || q->count < 16)) {
    if (q->last)
      q->last->next = &job;
    else
      q->first = &job;
    q->last = &job;
    q->count++;
    job.enqueued = uv_hrtime();
    if (q->count > q->peak)
      q->peak = q->count;
    uv_cond_signal(&lane.ready);
    uint64_t deadline = job.enqueued + 1000000000;
    uv_mutex_unlock(&lane.lock);
    int borrowed = rf_http_writer_wait_begin();
    uv_mutex_lock(&lane.lock);
    lane.borrowed_workers += (unsigned)borrowed;
    while (!job.done) {
      if (job.started) {
        uv_cond_wait(&job.wake, &lane.lock);
        continue;
      }
      uint64_t now = uv_hrtime();
      if (now >= deadline) {
        remove_job(q, &job);
        break;
      }
      uv_cond_timedwait(&job.wake, &lane.lock, deadline - now);
    }
    rf_http_writer_wait_end();
  }
  if (!job.done)
    q->rejected++;
  uv_mutex_unlock(&lane.lock);
  uv_cond_destroy(&job.wake);
  return job.done ? job.result : rejected();
}
void rf_data_stop(void) {
  if (lane.running) {
    uv_mutex_lock(&lane.lock);
    lane.stop = 1;
    uv_cond_signal(&lane.ready);
    uv_mutex_unlock(&lane.lock);
    uv_thread_join(&lane.worker);
    lane.running = 0;
  }
  rf_storage_shutdown();
}

size_t rf_writer_metrics_format(char *out, size_t cap) {
  queue snapshot[2];
  uv_once(&locks, init_locks);
  uv_mutex_lock(&lane.lock);
  snapshot[0] = lane.urgent;
  snapshot[1] = lane.batch;
  unsigned borrowed = lane.borrowed_workers;
  uv_mutex_unlock(&lane.lock);
  int header = snprintf(out, cap, "roc_web_writer_relief_workers_total %u\n", borrowed);
  if (header < 0 || (size_t)header >= cap) return cap;
  size_t used = (size_t)header;
  for (unsigned i = 0; i < 2; ++i) {
    const queue *q = &snapshot[i];
    const char *label = i ? "ingest" : "interactive";
    const struct {
      const char *name;
      uint64_t value;
    } values[] = {{"completed_total", q->completed},
                  {"rejected_total", q->rejected},
                  {"queue_depth", q->count},
                  {"queue_high_water", q->peak},
                  {"wait_nanoseconds_total", q->wait_ns},
                  {"wait_nanoseconds_max", q->wait_max_ns},
                  {"work_nanoseconds_total", q->work_ns},
                  {"work_nanoseconds_max", q->work_max_ns}};
    for (size_t j = 0; j < sizeof(values) / sizeof(values[0]); ++j) {
      int n = snprintf(out + used, cap - used,
                       "roc_web_writer_%s{lane=\"%s\"} %llu\n", values[j].name,
                       label, (unsigned long long)values[j].value);
      if (n < 0 || (size_t)n >= cap - used)
        return cap;
      used += (size_t)n;
    }
  }
  return used;
}
