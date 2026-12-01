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
extern size_t rf_checkpoint_metrics_format(char *, size_t);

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
  uint64_t groups, grouped_commands;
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
/* Selection stays FIFO within each lane, with at most four urgent dequeues
 * before a waiting ingest. Do not pass a restore, migration, or raw exec. */
static queue *next_queue(void) {
  if (lane.batch.first && (!lane.urgent.first || lane.streak >= 4))
    return &lane.batch;
  return &lane.urgent;
}
static void retire(write_job *job, queue *q, char *answer, uint64_t work) {
  q->completed++;
  q->work_ns += work;
  if (work > q->work_max_ns)
    q->work_max_ns = work;
  job->result = answer;
  job->done = 1;
  uv_cond_signal(&job->wake);
}
static void writer(void *unused) {
  (void)unused;
  uv_mutex_lock(&lane.lock);
  for (;;) {
    while (!lane.stop && !lane.urgent.first && !lane.batch.first)
      uv_cond_wait(&lane.ready, &lane.lock);
    if (!lane.urgent.first && !lane.batch.first)
      break;
    write_job *jobs[RF_STORAGE_COMMAND_GROUP_MAX];
    queue *owners[RF_STORAGE_COMMAND_GROUP_MAX];
    const char *payloads[RF_STORAGE_COMMAND_GROUP_MAX];
    char *answers[RF_STORAGE_COMMAND_GROUP_MAX] = {0};
    unsigned n = 0;
    uint64_t begin = uv_hrtime();
    while (n < RF_STORAGE_COMMAND_GROUP_MAX && (lane.urgent.first || lane.batch.first)) {
      queue *q = next_queue();
      write_job *job = q->first;
      int command = !strcmp(job->op, "db.command");
      if (n && !command)
        break;
      remove_job(q, job);
      uint64_t wait = begin - job->enqueued;
      if (wait >= 1000000000ULL) {
        q->rejected++;
        job->result = rejected();
        job->done = 1;
        uv_cond_signal(&job->wake);
        continue;
      }
      if (q == &lane.batch)
        lane.streak = 0;
      else if (lane.streak < 4)
        lane.streak++;
      job->started = 1;
      q->wait_ns += wait;
      if (wait > q->wait_max_ns)
        q->wait_max_ns = wait;
      jobs[n] = job;
      owners[n] = q;
      payloads[n++] = job->json;
      if (!command)
        break;
    }
    if (n == 0)
      continue;
    uv_mutex_unlock(&lane.lock);
    int outcome = n > 1 ? rf_storage_command_group(payloads, answers, n)
                        : RF_GROUP_UNAVAILABLE;
    if (outcome != RF_GROUP_UNAVAILABLE) {
      uv_mutex_lock(&lane.lock);
      uint64_t elapsed = uv_hrtime() - begin;
      if (outcome == RF_GROUP_COMMITTED) {
        lane.groups++;
        lane.grouped_commands += n;
      }
      for (unsigned i = 0; i < n; i++)
        retire(jobs[i], owners[i], answers[i], elapsed);
      continue;
    }

    /* A declined group has no committed work. Release each caller immediately
     * after its own transaction, respecting its original queue deadline. */
    for (unsigned i = 0; i < n; i++) {
      uint64_t started = uv_hrtime();
      int expired = n > 1 && started - jobs[i]->enqueued >= 1000000000ULL;
      char *answer = expired ? rejected() : rf_storage(jobs[i]->op, payloads[i]);
      uv_mutex_lock(&lane.lock);
      if (expired) {
        owners[i]->rejected++;
        jobs[i]->result = answer;
        jobs[i]->done = 1;
        uv_cond_signal(&jobs[i]->wake);
      } else {
        retire(jobs[i], owners[i], answer, uv_hrtime() - started);
      }
      if (i + 1 < n)
        uv_mutex_unlock(&lane.lock);
    }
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
  uint64_t groups = lane.groups, grouped = lane.grouped_commands;
  uv_mutex_unlock(&lane.lock);
  int header = snprintf(out, cap,
                        "roc_web_writer_relief_workers_total %u\n"
                        "roc_web_writer_groups_total "
                        "%llu\nroc_web_writer_grouped_commands_total %llu\n",
                        borrowed, (unsigned long long)groups,
                        (unsigned long long)grouped);
  if (header < 0 || (size_t)header >= cap)
    return cap;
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
  size_t remaining = cap - used;
  size_t n = rf_checkpoint_metrics_format(out + used, remaining);
  return n < remaining ? used + n : cap;
}
