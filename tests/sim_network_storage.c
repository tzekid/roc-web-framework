/*
 * Seeded deterministic integration simulator coupling:
 *   1. The shipping Zig admission & stream scheduler (native/scheduler.zig)
 *   2. The REAL native SQLite storage adapter (native/storage.c)
 *   3. The volatile/synced virtual SQLite disk VFS (tests/sim_vfs.h)
 *
 * Uses only public native APIs (rf_sched_*, rf_storage*, ROC_WEB_DB URI VFS
 * selection) and proves end-to-end across deterministic seeds:
 *   - Request/connection/job admission and saturation drops
 *   - Atomic command + monotonic revision + commit/wake delivery
 *   - Lost-wake race prevention (RF_PULL_ACT_REWAKE_NOW)
 *   - Client disconnect (lost HTTP response) + idempotent replay & conflict denial
 *   - Live transient disk I/O rollback without phantom revisions or wakes
 *   - Power cuts BEFORE and AFTER durable WAL sync + full storage/scheduler
 *     reboot from crash-consistent synced VFS snapshots (empty WAL SHM)
 *   - Post-reboot idempotent retry and SSE subscriber cursor replay with zero
 *     duplicated commands, zero lost durable commits, and zero phantom revisions
 */

#include "../native/rf.h"
#include "../native/storage.h"
#include "../native/transport_scheduler.h"
#include "sim_vfs.h"

#include <inttypes.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <uv.h>

_Static_assert(RF_DATA == 0 && RF_WAIT == 1 && RF_END == 2 && RF_ERROR == 3 &&
                   RF_WAIT_REVISION == 4,
               "rf_pull_result enum mismatch with native/scheduler.zig");

#define SIM_DEFAULT_SEEDS 500u
#define SIM_MAX_CMDS 48
#define SIM_MAX_SUBS 3
#define SIM_SCOPE "sim/orders"
#define SIM_VFS_NAME "rf-sim-live"
#define SIM_DB_URI "file:sim.db?vfs=" SIM_VFS_NAME

typedef enum {
  CMD_UNSENT = 0,
  CMD_ACKED = 1,
  CMD_AMBIGUOUS = 2,
  CMD_REJECTED = 3
} cmd_state;

typedef struct {
  char key[48];
  int64_t amount;
  char note[48];
  cmd_state state;
  int64_t expected_rev;
  bool ever_committed;
} sim_cmd;

typedef struct {
  rf_sched_stream node;
  int id;
  bool active;
  bool conn_held;
  bool backpressured;
  bool has_timer;
  uint64_t timer_due_ms;
  int64_t last_seen_rev;
  int observed_count;
  int64_t observed_revs[SIM_MAX_CMDS];
  char observed_keys[SIM_MAX_CMDS][48];
} sim_sub;

typedef struct {
  uint64_t seeds_run;
  uint64_t commands_admitted;
  uint64_t commands_committed;
  uint64_t admission_drops_jobs;
  uint64_t admission_drops_conns;
  uint64_t client_disconnects;
  uint64_t disconnect_replays;
  uint64_t conflict_rejections;
  uint64_t transient_io_rollbacks;
  uint64_t power_cuts_total;
  uint64_t power_cuts_before_sync;
  uint64_t power_cuts_after_sync;
  uint64_t post_cut_replays;
  uint64_t post_cut_fresh_commits;
  uint64_t commit_wakes;
  uint64_t immediate_rewakes;
  uint64_t timer_heartbeats;
  uint64_t aborted_write_leases;
  uint64_t subscriber_events_delivered;
} sim_stats;

typedef struct {
  unsigned seed;
  uint64_t rng;
  uint64_t now_ms;
  uint64_t cur_wake_epoch;
  uint64_t generation_id;
  uint32_t max_conns;
  uint32_t max_jobs;
  uint32_t max_streams;
  char db_epoch[64];

  rf_scheduler sched;
  rf_sim_disk *live;
  rf_sim_disk *frozen;

  sim_cmd cmds[SIM_MAX_CMDS];
  int cmd_count;

  sim_sub subs[SIM_MAX_SUBS];
  int sub_count;

  sim_stats *stats;
} sim_ctx;

static uint64_t rng_next(uint64_t *state) {
  uint64_t x = *state ? *state : 0x9e3779b97f4a7c15ULL;
  x ^= x >> 12;
  x ^= x << 25;
  x ^= x >> 27;
  *state = x;
  return x * 0x2545F4914F6CDD1DULL;
}

static uint32_t rng_range(uint64_t *state, uint32_t bound) {
  return (uint32_t)(rng_next(state) % bound);
}

#define SIM_CHECK(cond, msg, ctx_seed, detail)                                 \
  do {                                                                         \
    if (!(cond)) {                                                             \
      fprintf(stderr, "SIM FAIL [seed=%u]: %s (%s)\n", (ctx_seed), (msg),      \
              (detail) ? (detail) : "");                                       \
      abort();                                                                 \
    }                                                                          \
  } while (0)

/* ---- Minimal deterministic JSON extractors for rf_storage replies ---- */

static bool json_is_ok(const char *s) {
  return s != NULL && strncmp(s, "{\"ok\":", 6) == 0;
}

static bool json_extract_str_from(const char *start, const char *key,
                                  char *out, size_t cap,
                                  const char **after_out) {
  char pat[96];
  snprintf(pat, sizeof(pat), "\"%s\":\"", key);
  const char *p = strstr(start, pat);
  if (!p) {
    return false;
  }
  p += strlen(pat);
  size_t i = 0;
  while (*p && *p != '"') {
    if (*p == '\\' && p[1]) {
      p++;
    }
    if (i + 1 < cap) {
      out[i++] = *p;
    }
    p++;
  }
  if (*p != '"') {
    return false;
  }
  out[i] = '\0';
  if (after_out) {
    *after_out = p + 1;
  }
  return true;
}

static bool json_extract_i64_from(const char *start, const char *key,
                                  int64_t *out, const char **after_out) {
  char pat[96];
  snprintf(pat, sizeof(pat), "\"%s\":", key);
  const char *p = strstr(start, pat);
  if (!p) {
    return false;
  }
  p += strlen(pat);
  char *end = NULL;
  long long v = strtoll(p, &end, 10);
  if (end == p) {
    return false;
  }
  *out = (int64_t)v;
  if (after_out) {
    *after_out = end;
  }
  return true;
}

static bool json_extract_bool(const char *s, const char *key, bool *out) {
  char pat_t[96], pat_f[96];
  snprintf(pat_t, sizeof(pat_t), "\"%s\":true", key);
  snprintf(pat_f, sizeof(pat_f), "\"%s\":false", key);
  if (strstr(s, pat_t)) {
    *out = true;
    return true;
  }
  if (strstr(s, pat_f)) {
    *out = false;
    return true;
  }
  return false;
}

/* ---- Storage wrapper honoring real production scope hooks ---- */

static char *sim_storage_call(sim_ctx *sim, const char *op, const char *json) {
  uint64_t scope = rf_storage_scope_enter(sim->generation_id);
  char *res = rf_storage(op, json);
  rf_storage_scope_leave(scope);
  SIM_CHECK(res != NULL, "rf_storage returned NULL", sim->seed, op);
  return res;
}

static void assert_disk_handles_closed(const rf_sim_disk *d, unsigned seed) {
  for (unsigned i = 0; i < RF_SIM_DISK_FILES; i++) {
    SIM_CHECK(d->files[i].open_count == 0,
              "virtual disk leaked open SQLite file handle across shutdown",
              seed, d->files[i].name);
  }
}

static void assert_sched_invariants(const sim_ctx *sim) {
  const rf_scheduler *s = &sim->sched;
  SIM_CHECK(s->active_connections <= s->max_connections,
            "active_connections exceeded max", sim->seed, NULL);
  SIM_CHECK(s->active_jobs <= s->max_jobs, "active_jobs exceeded max",
            sim->seed, NULL);
  SIM_CHECK(s->active_pull_jobs <= s->max_pull_jobs,
            "active_pull_jobs exceeded max", sim->seed, NULL);
  SIM_CHECK(s->active_handler_jobs + s->active_pull_jobs == s->active_jobs,
            "active_jobs accounting drift", sim->seed, NULL);
  SIM_CHECK(s->active_streams <= s->max_streams, "active_streams exceeded max",
            sim->seed, NULL);
}

/* ---- Scheduler wake callback ---- */

static uint8_t sim_wake_cb(void *user_ctx, void *stream_ctx, int32_t stream_id,
                           rf_sched_stream *stream) {
  sim_ctx *sim = (sim_ctx *)user_ctx;
  sim_sub *sub = (sim_sub *)stream_ctx;
  (void)stream_id;
  (void)stream;
  sub->has_timer = false;
  sim->stats->commit_wakes++;
  if (!sub->active || sub->backpressured) {
    return 0u;
  }
  return 1u;
}

/* ---- Subscriber management & pull pump ---- */

static void sim_sub_open(sim_ctx *sim, int idx) {
  sim_sub *sub = &sim->subs[idx];
  memset(&sub->node, 0, sizeof(sub->node));
  sub->id = idx + 1;
  sub->backpressured = false;
  sub->has_timer = false;
  sub->timer_due_ms = 0;

  if (!rf_sched_admit_conn(&sim->sched)) {
    sim->stats->admission_drops_conns++;
    return;
  }
  if (!rf_sched_stream_admit(&sim->sched, &sub->node, sub, sub->id)) {
    rf_sched_release_conn(&sim->sched);
    return;
  }
  sub->active = true;
  sub->conn_held = true;
  (void)rf_sched_stream_request_pull(&sim->sched, &sub->node, sim->now_ms);
  assert_sched_invariants(sim);
}

static void sim_sub_close(sim_ctx *sim, int idx, uint8_t canceled) {
  sim_sub *sub = &sim->subs[idx];
  if (!sub->active) {
    return;
  }
  rf_sched_close_result cr =
      rf_sched_stream_close(&sim->sched, &sub->node, canceled);
  if (cr.cancel_timer) {
    sub->has_timer = false;
  }
  sub->active = false;
  if (sub->conn_held) {
    rf_sched_release_conn(&sim->sched);
    sub->conn_held = false;
  }
  assert_sched_invariants(sim);
}

static sim_cmd *find_cmd_by_key(sim_ctx *sim, const char *key) {
  for (int i = 0; i < sim->cmd_count; i++) {
    if (strcmp(sim->cmds[i].key, key) == 0) {
      return &sim->cmds[i];
    }
  }
  return NULL;
}

/* Execute one pull step for a subscriber that has already been admitted a pull
 * job, returning the rf_pull_result to feed into rf_sched_stream_on_pull_result. */
static uint32_t execute_sub_pull(sim_ctx *sim, sim_sub *sub) {
  char req[256];
  snprintf(req, sizeof(req),
           "{\"cursor\":{\"epoch\":\"%s\",\"revision\":%" PRId64
           "},\"stream\":\"orders\",\"limit\":4}",
           sim->db_epoch, sub->last_seen_rev);
  char *res = sim_storage_call(sim, "db.events", req);
  SIM_CHECK(json_is_ok(res), "db.events failed in subscriber pull", sim->seed,
            res);
  char status[32] = "";
  SIM_CHECK(json_extract_str_from(res, "status", status, sizeof(status), NULL),
            "db.events missing status", sim->seed, res);
  SIM_CHECK(strcmp(status, "ok") == 0,
            "unexpected db.events status (expected ok without gap/reset)",
            sim->seed, res);

  const char *ev_arr = strstr(res, "\"events\":[");
  SIM_CHECK(ev_arr != NULL, "db.events missing events array", sim->seed, res);
  const char *p = ev_arr + strlen("\"events\":[");
  int delivered = 0;
  while (*p && *p != ']') {
    const char *obj = strchr(p, '{');
    const char *arr_end = strchr(p, ']');
    if (!obj || (arr_end && obj > arr_end)) {
      break;
    }
    int64_t rev = 0;
    char entity_id[48] = "";
    const char *after_rev = NULL;
    const char *after_eid = NULL;
    SIM_CHECK(json_extract_i64_from(obj, "revision", &rev, &after_rev),
              "event missing revision", sim->seed, obj);
    SIM_CHECK(json_extract_str_from(after_rev, "entity_id", entity_id,
                                    sizeof(entity_id), &after_eid),
              "event missing entity_id", sim->seed, obj);

    /* Strict monotonic contiguous delivery, zero duplicates, zero gaps! */
    SIM_CHECK(rev == sub->last_seen_rev + 1,
              "non-contiguous or duplicate revision delivered to subscriber",
              sim->seed, res);
    sim_cmd *cmd = find_cmd_by_key(sim, entity_id);
    SIM_CHECK(cmd != NULL, "phantom revision with unknown entity_id", sim->seed,
              entity_id);
    SIM_CHECK(cmd->state != CMD_REJECTED && cmd->state != CMD_UNSENT,
              "phantom revision for rejected/unsent command", sim->seed,
              entity_id);
    if (cmd->expected_rev != 0) {
      SIM_CHECK(cmd->expected_rev == rev,
                "subscriber observed mismatched revision for command",
                sim->seed, entity_id);
    }
    SIM_CHECK(sub->observed_count < SIM_MAX_CMDS, "observed_revs overflow",
              sim->seed, NULL);
    sub->observed_revs[sub->observed_count] = rev;
    snprintf(sub->observed_keys[sub->observed_count],
             sizeof(sub->observed_keys[sub->observed_count]), "%s", entity_id);
    sub->observed_count++;
    sub->last_seen_rev = rev;
    sim->stats->subscriber_events_delivered++;
    delivered++;

    /* Advance past this event object to the next comma or closing ']'. */
    const char *next_rev = strstr(after_eid, "{\"revision\":");
    if (!next_rev) {
      break;
    }
    p = next_rev;
  }

  rf_storage_free(res);
  return delivered > 0 ? (uint32_t)RF_DATA : (uint32_t)RF_WAIT_REVISION;
}

static void pump_subscribers(sim_ctx *sim, bool release_backpressure) {
  for (int guard = 0; guard < 128; guard++) {
    bool progressed = false;

    for (int i = 0; i < sim->sub_count; i++) {
      sim_sub *sub = &sim->subs[i];
      if (!sub->active) {
        continue;
      }
      if (release_backpressure && sub->backpressured) {
        sub->backpressured = false;
        if (sub->node.state == RF_STREAM_IDLE) {
          (void)rf_sched_stream_request_pull(&sim->sched, &sub->node,
                                             sim->now_ms);
          progressed = true;
        }
      }
      if (sub->has_timer && sim->now_ms >= sub->timer_due_ms) {
        sub->has_timer = false;
        uint32_t ta =
            rf_sched_stream_on_timer(&sim->sched, &sub->node, sim->now_ms);
        if (ta == RF_TIMER_ACT_ENQUEUED) {
          sim->stats->timer_heartbeats++;
          progressed = true;
        }
      }
    }

    rf_sched_stream *st = NULL;
    while (rf_sched_pop_ready_pull(&sim->sched, sim->now_ms, &st)) {
      progressed = true;
      sim_sub *sub = (sim_sub *)st->ctx;
      SIM_CHECK(rf_sched_admit_pull_job(&sim->sched, st) == 1u,
                "failed to admit ready pull job", sim->seed, NULL);
      uint64_t snap_epoch = sim->cur_wake_epoch;
      uint32_t pull_res = execute_sub_pull(sim, sub);
      rf_sched_pull_action act = rf_sched_stream_on_pull_result(
          &sim->sched, st, pull_res, snap_epoch, 250u, sim->cur_wake_epoch,
          sim->now_ms);
      if (act.kind == RF_PULL_ACT_EMIT_DATA) {
        (void)rf_sched_stream_request_pull(&sim->sched, st, sim->now_ms);
      } else if (act.kind == RF_PULL_ACT_START_REV_WAIT ||
                 act.kind == RF_PULL_ACT_START_TIMER) {
        sub->has_timer = true;
        sub->timer_due_ms = sim->now_ms + act.timer_ms;
      } else if (act.kind == RF_PULL_ACT_REWAKE_NOW) {
        sim->stats->immediate_rewakes++;
      } else {
        SIM_CHECK(false, "unexpected pull action kind", sim->seed, NULL);
      }
      assert_sched_invariants(sim);
    }

    if (!progressed) {
      break;
    }
  }
}

/* ---- Build canonical db.command JSON payload ---- */

static void build_command_json(const sim_cmd *cmd, int64_t amount_override,
                               const char *note_override, char *buf,
                               size_t cap) {
  int64_t amt = amount_override >= 0 ? amount_override : cmd->amount;
  const char *note = note_override ? note_override : cmd->note;
  snprintf(buf, cap,
           "{"
           "\"statements\":[{"
           "\"sql\":\"INSERT INTO orders(id,amount,note) VALUES(:id,:amount,:note)\","
           "\"params\":{\"id\":\"%s\",\"amount\":%" PRId64 ",\"note\":\"%s\"}"
           "}],"
           "\"idempotency\":{\"scope\":\"%s\",\"key\":\"%s\"},"
           "\"events\":[{"
           "\"stream\":\"orders\",\"type\":\"created\",\"entity_id\":\"%s\","
           "\"payload\":{\"amount\":%" PRId64 ",\"note\":\"%s\"}"
           "}]"
           "}",
           cmd->key, amt, note, SIM_SCOPE, cmd->key, cmd->key, amt, note);
}

/* ---- Execute a command through the REAL Zig scheduler + REAL native/storage.c ---- */

typedef struct {
  bool admitted;
  bool ok;
  bool replayed;
  int64_t revision;
} cmd_outcome;

static cmd_outcome run_command_via_scheduler(sim_ctx *sim, int cmd_idx,
                                             bool disconnect_before_reply,
                                             int64_t conflict_amount,
                                             const char *conflict_note,
                                             bool arm_power_cut,
                                             unsigned cut_tick) {
  cmd_outcome out;
  memset(&out, 0, sizeof(out));
  sim_cmd *cmd = &sim->cmds[cmd_idx];

  if (!rf_sched_admit_conn(&sim->sched)) {
    sim->stats->admission_drops_conns++;
    return out;
  }
  if (!rf_sched_admit_handler_job(&sim->sched)) {
    sim->stats->admission_drops_jobs++;
    rf_sched_release_conn(&sim->sched);
    return out;
  }
  out.admitted = true;
  sim->stats->commands_admitted++;
  assert_sched_invariants(sim);

  char json[1024];
  build_command_json(cmd, conflict_amount, conflict_note, json, sizeof(json));

  if (arm_power_cut) {
    sim->live->ticks = 0;
    sim->live->cut = cut_tick;
    sim->live->cut_fired = 0;
    sim->live->snapshot = sim->frozen;
  }

  uint64_t start_ms = sim->now_ms;
  sim->now_ms += 1u + rng_range(&sim->rng, 5u);
  char *res = sim_storage_call(sim, "db.command", json);

  if (arm_power_cut) {
    if (!sim->live->cut_fired) {
      /* Cut happened right after durable COMMIT, before HTTP reply went out! */
      rf_sim_disk_snapshot(sim->live, sim->frozen);
    }
    sim->live->snapshot = NULL;
    rf_storage_free(res);
    rf_sched_finish_handler_job(&sim->sched, 1u);
    rf_sched_release_conn(&sim->sched);
    return out;
  }

  out.ok = json_is_ok(res);
  if (out.ok) {
    SIM_CHECK(json_extract_bool(res, "replayed", &out.replayed),
              "db.command reply missing replayed", sim->seed, res);
    SIM_CHECK(json_extract_i64_from(res, "revision", &out.revision, NULL),
              "db.command reply missing revision", sim->seed, res);
    if (!out.replayed) {
      sim->stats->commands_committed++;
      sim->cur_wake_epoch++;
      (void)rf_sched_on_commit_wake(&sim->sched, sim->cur_wake_epoch,
                                    sim->now_ms, sim_wake_cb, sim);
    }
  }

  rf_storage_free(res);
  rf_sched_record_request_duration(&sim->sched, sim->now_ms - start_ms);
  rf_sched_finish_handler_job(&sim->sched, disconnect_before_reply ? 1u : 0u);
  rf_sched_release_conn(&sim->sched);
  assert_sched_invariants(sim);
  return out;
}

/* ---- Full durable consistency & oracle verifier ---- */

static int64_t verify_durable_state(sim_ctx *sim, const char *phase,
                                    int cut_cmd_idx, bool *out_cut_survived) {
  /* 1. SQLite integrity_check + foreign_key_check */
  char *ver = sim_storage_call(sim, "db.verify", "{}");
  SIM_CHECK(json_is_ok(ver) && strstr(ver, "\"integrity\":\"ok\"") != NULL &&
                strstr(ver, "\"foreign_key_violations\":[]") != NULL,
            "db.verify failed", sim->seed, ver);
  rf_storage_free(ver);

  /* 2. Current cursor + preserved db_epoch */
  char *cur = sim_storage_call(sim, "db.cursor", "{}");
  SIM_CHECK(json_is_ok(cur), "db.cursor failed", sim->seed, cur);
  char epoch_now[64] = "";
  int64_t head_rev = -1;
  SIM_CHECK(json_extract_str_from(cur, "epoch", epoch_now, sizeof(epoch_now),
                                  NULL),
            "db.cursor missing epoch", sim->seed, cur);
  SIM_CHECK(json_extract_i64_from(cur, "revision", &head_rev, NULL),
            "db.cursor missing revision", sim->seed, cur);
  rf_storage_free(cur);
  SIM_CHECK(strcmp(epoch_now, sim->db_epoch) == 0,
            "db_epoch changed unexpectedly across crash recovery", sim->seed,
            phase);
  SIM_CHECK(head_rev >= 0 && head_rev <= SIM_MAX_CMDS,
            "head_rev out of bounds", sim->seed, phase);

  /* 3. Read all rows from orders via real pooled reader */
  char *qres = sim_storage_call(
      sim, "db.query",
      "{\"sql\":\"SELECT id, amount, note FROM orders ORDER BY rowid ASC\"}");
  SIM_CHECK(json_is_ok(qres), "db.query failed", sim->seed, qres);

  char row_ids[SIM_MAX_CMDS][48];
  int64_t row_amounts[SIM_MAX_CMDS];
  char row_notes[SIM_MAX_CMDS][48];
  int row_count = 0;
  const char *rows_arr = strstr(qres, "\"rows\":[");
  SIM_CHECK(rows_arr != NULL, "db.query missing rows", sim->seed, qres);
  const char *rp = rows_arr + strlen("\"rows\":[");
  while (*rp && *rp != ']') {
    const char *obj = strchr(rp, '{');
    const char *arr_end = strchr(rp, ']');
    if (!obj || (arr_end && obj > arr_end)) {
      break;
    }
    const char *after = NULL;
    SIM_CHECK(row_count < SIM_MAX_CMDS, "too many order rows (duplicate?)",
              sim->seed, qres);
    SIM_CHECK(json_extract_str_from(obj, "id", row_ids[row_count],
                                    sizeof(row_ids[row_count]), &after),
              "order row missing id", sim->seed, obj);
    SIM_CHECK(json_extract_i64_from(after, "amount", &row_amounts[row_count],
                                    &after),
              "order row missing amount", sim->seed, obj);
    SIM_CHECK(json_extract_str_from(after, "note", row_notes[row_count],
                                    sizeof(row_notes[row_count]), &after),
              "order row missing note", sim->seed, obj);
    /* Enforce zero duplicate order IDs! */
    for (int prev = 0; prev < row_count; prev++) {
      SIM_CHECK(strcmp(row_ids[prev], row_ids[row_count]) != 0,
                "DUPLICATE command row detected in orders table", sim->seed,
                row_ids[row_count]);
    }
    row_count++;
    const char *next_obj = strstr(after, "{\"id\":");
    if (!next_obj) {
      break;
    }
    rp = next_obj;
  }
  rf_storage_free(qres);

  /* 4. Read all events from revision 0 via real db.events */
  char ev_req[256];
  snprintf(ev_req, sizeof(ev_req),
           "{\"cursor\":{\"epoch\":\"%s\",\"revision\":0},"
           "\"stream\":\"orders\",\"limit\":128}",
           sim->db_epoch);
  char *eres = sim_storage_call(sim, "db.events", ev_req);
  SIM_CHECK(json_is_ok(eres), "db.events full scan failed", sim->seed, eres);

  int64_t ev_revs[SIM_MAX_CMDS];
  char ev_ids[SIM_MAX_CMDS][48];
  int ev_count = 0;
  const char *ev_arr = strstr(eres, "\"events\":[");
  SIM_CHECK(ev_arr != NULL, "db.events missing events", sim->seed, eres);
  const char *ep = ev_arr + strlen("\"events\":[");
  while (*ep && *ep != ']') {
    const char *obj = strchr(ep, '{');
    const char *arr_end = strchr(ep, ']');
    if (!obj || (arr_end && obj > arr_end)) {
      break;
    }
    const char *after = NULL;
    SIM_CHECK(ev_count < SIM_MAX_CMDS, "too many events (phantom/duplicate?)",
              sim->seed, eres);
    SIM_CHECK(json_extract_i64_from(obj, "revision", &ev_revs[ev_count],
                                    &after),
              "event missing revision", sim->seed, obj);
    SIM_CHECK(json_extract_str_from(after, "entity_id", ev_ids[ev_count],
                                    sizeof(ev_ids[ev_count]), &after),
              "event missing entity_id", sim->seed, obj);
    ev_count++;
    const char *next_obj = strstr(after, "{\"revision\":");
    if (!next_obj) {
      break;
    }
    ep = next_obj;
  }
  rf_storage_free(eres);

  /* 5. Atomic 1-to-1 agreement: orders == events == head_revision! */
  SIM_CHECK(row_count == ev_count && (int64_t)row_count == head_rev,
            "data rows, event log, and head_revision disagree (torn/phantom)",
            sim->seed, phase);

  bool seen_cmd[SIM_MAX_CMDS];
  memset(seen_cmd, 0, sizeof(seen_cmd));

  for (int i = 0; i < row_count; i++) {
    SIM_CHECK(ev_revs[i] == (int64_t)(i + 1),
              "non-contiguous event revision sequence", sim->seed, phase);
    SIM_CHECK(strcmp(row_ids[i], ev_ids[i]) == 0,
              "order row and event log entity_id mismatch", sim->seed,
              row_ids[i]);

    int found = -1;
    for (int k = 0; k < sim->cmd_count; k++) {
      if (strcmp(sim->cmds[k].key, row_ids[i]) == 0) {
        found = k;
        break;
      }
    }
    SIM_CHECK(found >= 0, "unknown/phantom command key in DB", sim->seed,
              row_ids[i]);
    sim_cmd *cmd = &sim->cmds[found];
    SIM_CHECK(cmd->state != CMD_REJECTED && cmd->state != CMD_UNSENT,
              "rejected or unsent command appeared in DB", sim->seed, cmd->key);
    SIM_CHECK(row_amounts[i] == cmd->amount &&
                  strcmp(row_notes[i], cmd->note) == 0,
              "command payload corrupted or overwritten by conflict", sim->seed,
              cmd->key);
    if (cmd->expected_rev != 0) {
      SIM_CHECK(cmd->expected_rev == ev_revs[i],
                "committed command revision changed after recovery", sim->seed,
                cmd->key);
    } else {
      cmd->expected_rev = ev_revs[i];
    }
    cmd->ever_committed = true;
    seen_cmd[found] = true;
  }

  /* 6. Zero lost acknowledged commits! */
  for (int k = 0; k < sim->cmd_count; k++) {
    if (sim->cmds[k].state == CMD_ACKED) {
      SIM_CHECK(seen_cmd[k], "ACKNOWLEDGED DURABLE COMMIT LOST AFTER CRASH",
                sim->seed, sim->cmds[k].key);
    } else if (sim->cmds[k].state == CMD_REJECTED) {
      SIM_CHECK(!seen_cmd[k], "REJECTED COMMAND PRESENT IN DB", sim->seed,
                sim->cmds[k].key);
    }
  }

  if (cut_cmd_idx >= 0 && out_cut_survived) {
    *out_cut_survived = seen_cmd[cut_cmd_idx];
  }
  return head_rev;
}

/* ---- Verify every active subscriber caught up to exact contiguous [1..head] ---- */

static void verify_subscribers_caught_up(sim_ctx *sim, int64_t expected_head) {
  pump_subscribers(sim, true);
  for (int i = 0; i < sim->sub_count; i++) {
    sim_sub *sub = &sim->subs[i];
    if (!sub->active) {
      continue;
    }
    SIM_CHECK(sub->last_seen_rev == expected_head,
              "subscriber failed to catch up to durable head_revision",
              sim->seed, NULL);
    SIM_CHECK(sub->observed_count == (int)expected_head,
              "subscriber event count mismatch (lost or duplicate event)",
              sim->seed, NULL);
    for (int r = 0; r < sub->observed_count; r++) {
      SIM_CHECK(sub->observed_revs[r] == (int64_t)(r + 1),
                "subscriber revision sequence gap/duplicate", sim->seed, NULL);
      sim_cmd *cmd = find_cmd_by_key(sim, sub->observed_keys[r]);
      SIM_CHECK(cmd != NULL && cmd->expected_rev == (int64_t)(r + 1),
                "subscriber observed wrong entity_id for revision", sim->seed,
                sub->observed_keys[r]);
    }
  }
}

/* ---- Allocate next deterministic command in oracle ---- */

static int next_cmd(sim_ctx *sim) {
  SIM_CHECK(sim->cmd_count < SIM_MAX_CMDS, "SIM_MAX_CMDS exceeded", sim->seed,
            NULL);
  int idx = sim->cmd_count++;
  sim_cmd *c = &sim->cmds[idx];
  memset(c, 0, sizeof(*c));
  snprintf(c->key, sizeof(c->key), "k-%u-%d", sim->seed, idx);
  c->amount = (int64_t)(100 + rng_range(&sim->rng, 9000));
  snprintf(c->note, sizeof(c->note), "order-%u-%d", sim->seed, idx);
  c->state = CMD_UNSENT;
  return idx;
}

/* ---- Exercise lost-wake race under the REAL Zig scheduler ---- */

static void exercise_lost_wake_race(sim_ctx *sim) {
  /* Ensure sub[0] is parked in RF_STREAM_WAITING_REV, then fire its timer so
   * it enters RF_STREAM_PULLING; commit a command BEFORE pull completion! */
  pump_subscribers(sim, true);
  sim_sub *sub = &sim->subs[0];
  if (!sub->active || sub->node.state != RF_STREAM_WAITING_REV) {
    return;
  }
  sim->now_ms = sub->timer_due_ms + 1u;
  sub->has_timer = false;
  uint32_t ta = rf_sched_stream_on_timer(&sim->sched, &sub->node, sim->now_ms);
  SIM_CHECK(ta == RF_TIMER_ACT_ENQUEUED, "heartbeat timer did not enqueue sub",
            sim->seed, NULL);
  sim->stats->timer_heartbeats++;

  rf_sched_stream *st = NULL;
  SIM_CHECK(rf_sched_pop_ready_pull(&sim->sched, sim->now_ms, &st) == 1u &&
                st == &sub->node,
            "failed to pop sub[0] for lost-wake race", sim->seed, NULL);
  SIM_CHECK(rf_sched_admit_pull_job(&sim->sched, st) == 1u,
            "failed to admit pull job for lost-wake race", sim->seed, NULL);

  /* Worker snapshots epoch & sees 0 new events before commit lands! */
  uint64_t snap_epoch = sim->cur_wake_epoch;
  uint32_t pull_res = execute_sub_pull(sim, sub);
  SIM_CHECK(pull_res == (uint32_t)RF_WAIT_REVISION,
            "expected RF_WAIT_REVISION before concurrent commit", sim->seed,
            NULL);

  /* Concurrent command commits BEFORE worker posts RF_WAIT_REVISION! */
  int cidx = next_cmd(sim);
  cmd_outcome oc =
      run_command_via_scheduler(sim, cidx, false, -1, NULL, false, 0);
  SIM_CHECK(oc.admitted && oc.ok && !oc.replayed,
            "lost-wake race command failed", sim->seed, sim->cmds[cidx].key);
  sim->cmds[cidx].state = CMD_ACKED;
  sim->cmds[cidx].expected_rev = oc.revision;
  sim->cmds[cidx].ever_committed = true;

  /* Now worker completes with stale snap_epoch < cur_wake_epoch! */
  rf_sched_pull_action act = rf_sched_stream_on_pull_result(
      &sim->sched, st, pull_res, snap_epoch, 250u, sim->cur_wake_epoch,
      sim->now_ms);
  SIM_CHECK(act.kind == RF_PULL_ACT_REWAKE_NOW,
            "Zig scheduler missed lost-wake race (expected REWAKE_NOW)",
            sim->seed, NULL);
  sim->stats->immediate_rewakes++;
  assert_sched_invariants(sim);

  /* Pumping immediately delivers the committed revision without waiting! */
  pump_subscribers(sim, true);
  SIM_CHECK(sub->last_seen_rev == oc.revision,
            "sub[0] did not receive revision after immediate rewake", sim->seed,
            NULL);
}

/* ---- Exercise admission saturation drops via REAL Zig scheduler ---- */

static void exercise_admission_saturation(sim_ctx *sim) {
  /* Hold all remaining job slots to force deterministic RF_DROP_MAX_JOBS. */
  uint32_t held_conns = 0;
  uint32_t held_jobs = 0;
  while (sim->sched.active_jobs < sim->sched.max_jobs &&
         sim->sched.active_connections < sim->sched.max_connections) {
    if (!rf_sched_admit_conn(&sim->sched)) {
      break;
    }
    held_conns++;
    if (!rf_sched_admit_handler_job(&sim->sched)) {
      rf_sched_release_conn(&sim->sched);
      held_conns--;
      break;
    }
    held_jobs++;
  }

  /* Now attempt a command -> MUST be rejected before touching SQLite! */
  int ridx = next_cmd(sim);
  cmd_outcome oc =
      run_command_via_scheduler(sim, ridx, false, -1, NULL, false, 0);
  SIM_CHECK(!oc.admitted, "expected admission rejection at saturation",
            sim->seed, sim->cmds[ridx].key);
  sim->cmds[ridx].state = CMD_REJECTED;

  for (uint32_t i = 0; i < held_jobs; i++) {
    rf_sched_finish_handler_job(&sim->sched, 0u);
  }
  for (uint32_t i = 0; i < held_conns; i++) {
    rf_sched_release_conn(&sim->sched);
  }
  assert_sched_invariants(sim);
}

/* ---- Boot / tear down simulated server process ---- */

static void init_scheduler(sim_ctx *sim) {
  rf_sched_config scfg;
  memset(&scfg, 0, sizeof(scfg));
  scfg.max_connections = sim->max_conns;
  scfg.max_jobs = sim->max_jobs;
  scfg.max_streams = sim->max_streams;
  scfg.default_rev_hb_ms = 250u;
  scfg.max_rev_hb_ms = 1000u;
  scfg.publish_global = 0u;
  rf_sched_init(&sim->sched, &scfg);
}

static void shutdown_server(sim_ctx *sim) {
  rf_sched_begin_shutdown(&sim->sched);
  for (int i = 0; i < sim->sub_count; i++) {
    sim_sub_close(sim, i, 1u);
  }
  SIM_CHECK(rf_sched_can_complete_shutdown(&sim->sched, 0u) == 1u,
            "scheduler could not complete graceful shutdown", sim->seed, NULL);
  rf_sched_set_pool_stopped(&sim->sched);
  rf_sched_deinit(&sim->sched);

  rf_storage_shutdown();
  assert_disk_handles_closed(sim->live, sim->seed);
}

/* ---- Execute one full power cut + reboot + idempotent retry + replay cycle ---- */

static void run_power_cut_cycle(sim_ctx *sim, unsigned max_cut_ticks) {
  int cidx = next_cmd(sim);
  sim->cmds[cidx].state = CMD_AMBIGUOUS;

  unsigned cut_tick = 1u + rng_range(&sim->rng, max_cut_ticks);
  (void)run_command_via_scheduler(sim, cidx, true, -1, NULL, true, cut_tick);
  sim->stats->power_cuts_total++;

  /* Server process dies cleanly (dead disk discarded; frozen snapshot preserved). */
  shutdown_server(sim);

  /* Reboot server from crash-consistent synced disk image (empty WAL SHM!). */
  rf_sim_disk_snapshot(sim->frozen, sim->live);
  sim->live->seed = (unsigned)rng_next(&sim->rng);
  sim->generation_id++;
  init_scheduler(sim);

  /* Re-verify durable disk state right after SQLite WAL recovery! */
  bool survived = false;
  int64_t rev_after_reboot =
      verify_durable_state(sim, "post-power-cut-reboot", cidx, &survived);
  if (survived) {
    sim->stats->power_cuts_after_sync++;
  } else {
    sim->stats->power_cuts_before_sync++;
  }

  /* Reconnect SSE subscribers from their PRE-CRASH last_seen_rev! */
  for (int i = 0; i < sim->sub_count; i++) {
    sim_sub_open(sim, i);
  }
  if (rng_range(&sim->rng, 2u) == 0u && sim->sub_count > 1) {
    sim->subs[1].backpressured = true;
  }

  /* Client retries the ambiguous power-cut command with the EXACT SAME
   * idempotency key and payload! */
  cmd_outcome retry =
      run_command_via_scheduler(sim, cidx, false, -1, NULL, false, 0);
  SIM_CHECK(retry.admitted && retry.ok,
            "post-reboot idempotent retry failed", sim->seed,
            sim->cmds[cidx].key);

  if (survived) {
    SIM_CHECK(retry.replayed == true,
              "DUPLICATE EXECUTION: survived command did not replay!",
              sim->seed, sim->cmds[cidx].key);
    SIM_CHECK(retry.revision == sim->cmds[cidx].expected_rev,
              "replayed command returned different revision!", sim->seed,
              sim->cmds[cidx].key);
    sim->stats->post_cut_replays++;
  } else {
    SIM_CHECK(retry.replayed == false,
              "PHANTOM REPLAY: uncommitted command claimed replayed!",
              sim->seed, sim->cmds[cidx].key);
    SIM_CHECK(retry.revision == rev_after_reboot + 1,
              "fresh post-cut retry did not receive next monotonic revision",
              sim->seed, sim->cmds[cidx].key);
    sim->cmds[cidx].expected_rev = retry.revision;
    sim->cmds[cidx].ever_committed = true;
    sim->stats->post_cut_fresh_commits++;
  }
  sim->cmds[cidx].state = CMD_ACKED;

  /* Conflicting retry with SAME key and DIFFERENT payload MUST be rejected! */
  cmd_outcome conflict = run_command_via_scheduler(
      sim, cidx, false, sim->cmds[cidx].amount + 777, "tampered", false, 0);
  SIM_CHECK(conflict.admitted && !conflict.ok,
            "idempotency conflict with tampered payload was not rejected!",
            sim->seed, sim->cmds[cidx].key);
  sim->stats->conflict_rejections++;

  int64_t head_after_retry =
      verify_durable_state(sim, "post-cut-retry", -1, NULL);
  verify_subscribers_caught_up(sim, head_after_retry);
}

/* ---- Run one complete deterministic seed ---- */

static void run_seed(unsigned seed, const rf_sim_disk *base, rf_sim_disk *live,
                     rf_sim_disk *frozen, const char *base_epoch,
                     sim_stats *stats) {
  sim_ctx sim;
  memset(&sim, 0, sizeof(sim));
  sim.seed = seed;
  sim.rng = (uint64_t)seed * 0x9e3779b97f4a7c15ULL + 0x517cc1b727220a95ULL;
  sim.now_ms = 1000u;
  sim.cur_wake_epoch = 1u;
  sim.generation_id = (uint64_t)seed * 100u + 1u;
  sim.max_conns = 6u + rng_range(&sim.rng, 3u); /* 6..8 */
  sim.max_jobs = 3u + rng_range(&sim.rng, 3u);  /* 3..5 */
  sim.max_streams = 2u + rng_range(&sim.rng, 2u); /* 2..3 */
  sim.sub_count = (int)sim.max_streams;
  if (sim.sub_count > SIM_MAX_SUBS) {
    sim.sub_count = SIM_MAX_SUBS;
  }
  snprintf(sim.db_epoch, sizeof(sim.db_epoch), "%s", base_epoch);
  sim.live = live;
  sim.frozen = frozen;
  sim.stats = stats;

  /* Vary reader pool size deterministically (1..4) across seeds. */
  char readers_env[8];
  snprintf(readers_env, sizeof(readers_env), "%u",
           1u + rng_range(&sim.rng, 4u));
  uv_os_setenv("ROC_WEB_DB_MAX_READERS", readers_env);

  /* Start from clean base disk snapshot. */
  rf_sim_disk_snapshot(base, live);
  live->seed = seed;
  rf_sim_disk_reset(frozen);

  init_scheduler(&sim);
  for (int i = 0; i < sim.sub_count; i++) {
    sim_sub_open(&sim, i);
  }

  /* 1. Initial acknowledged commands + backpressured subscriber wake test. */
  int initial_cmds = 1 + (int)rng_range(&sim.rng, 3u);
  for (int i = 0; i < initial_cmds; i++) {
    if (i == 0 && sim.sub_count > 1) {
      sim.subs[1].backpressured = true;
    }
    int cidx = next_cmd(&sim);
    cmd_outcome oc =
        run_command_via_scheduler(&sim, cidx, false, -1, NULL, false, 0);
    SIM_CHECK(oc.admitted && oc.ok && !oc.replayed,
              "initial command failed", seed, sim.cmds[cidx].key);
    sim.cmds[cidx].state = CMD_ACKED;
    sim.cmds[cidx].expected_rev = oc.revision;
    sim.cmds[cidx].ever_committed = true;
  }
  pump_subscribers(&sim, true);

  /* 2. Admission saturation drop (must never reach storage). */
  exercise_admission_saturation(&sim);

  /* 3. Lost-response client disconnect + exact idempotent retry + conflict denial. */
  {
    int didx = next_cmd(&sim);
    sim.cmds[didx].state = CMD_AMBIGUOUS;
    cmd_outcome lost =
        run_command_via_scheduler(&sim, didx, true, -1, NULL, false, 0);
    SIM_CHECK(lost.admitted && lost.ok && !lost.replayed,
              "lost-response command failed", seed, sim.cmds[didx].key);
    sim.cmds[didx].expected_rev = lost.revision;
    sim.cmds[didx].ever_committed = true;
    stats->client_disconnects++;

    /* Client never saw reply -> retries same (scope, key) + same payload! */
    cmd_outcome replay =
        run_command_via_scheduler(&sim, didx, false, -1, NULL, false, 0);
    SIM_CHECK(replay.admitted && replay.ok && replay.replayed &&
                  replay.revision == lost.revision,
              "disconnect idempotent retry did not replay original revision",
              seed, sim.cmds[didx].key);
    sim.cmds[didx].state = CMD_ACKED;
    stats->disconnect_replays++;

    /* Conflicting payload with same key MUST fail cleanly! */
    cmd_outcome bad = run_command_via_scheduler(
        &sim, didx, false, sim.cmds[didx].amount + 1, "different", false, 0);
    SIM_CHECK(bad.admitted && !bad.ok,
              "conflicting idempotency retry unexpectedly succeeded", seed,
              sim.cmds[didx].key);
    stats->conflict_rejections++;
  }

  /* 4. Lost-wake race between in-flight subscriber pull and concurrent commit. */
  exercise_lost_wake_race(&sim);

  /* 5. Live transient disk write/sync I/O fault -> atomic rollback -> clean retry. */
  {
    int fidx = next_cmd(&sim);
    sim.cmds[fidx].state = CMD_AMBIGUOUS;
    if (rng_range(&sim.rng, 2u) == 0u) {
      live->fail_write_once = SQLITE_IOERR_WRITE;
    } else {
      live->fail_sync_once = SQLITE_IOERR_FSYNC;
    }
    cmd_outcome failed =
        run_command_via_scheduler(&sim, fidx, false, -1, NULL, false, 0);
    live->fail_write_once = 0;
    live->fail_sync_once = 0;
    SIM_CHECK(failed.admitted && !failed.ok,
              "expected transient I/O fault rollback", seed,
              sim.cmds[fidx].key);
    stats->transient_io_rollbacks++;

    int64_t rev_before_retry =
        verify_durable_state(&sim, "after-transient-io-rollback", -1, NULL);

    /* Retry with the SAME idempotency key -> must NOT be poisoned, commits ONCE! */
    cmd_outcome ok_retry =
        run_command_via_scheduler(&sim, fidx, false, -1, NULL, false, 0);
    SIM_CHECK(ok_retry.admitted && ok_retry.ok && !ok_retry.replayed &&
                  ok_retry.revision == rev_before_retry + 1,
              "retry after transient I/O rollback failed or duplicated", seed,
              sim.cmds[fidx].key);
    sim.cmds[fidx].state = CMD_ACKED;
    sim.cmds[fidx].expected_rev = ok_retry.revision;
    sim.cmds[fidx].ever_committed = true;
  }

  int64_t pre_cut_head = verify_durable_state(&sim, "pre-cut", -1, NULL);
  verify_subscribers_caught_up(&sim, pre_cut_head);

  /* 5b. Unclosed interactive write transaction lease on client disconnect
   * MUST auto-rollback via rf_storage_scope_leave with zero phantom rows/revs! */
  {
    SIM_CHECK(rf_sched_admit_conn(&sim.sched) == 1u, "lease conn admit", seed,
              NULL);
    SIM_CHECK(rf_sched_admit_handler_job(&sim.sched) == 1u, "lease job admit",
              seed, NULL);
    uint64_t scope = rf_storage_scope_enter(sim.generation_id);
    char *beg = rf_storage("db.tx_begin", "{\"mode\":\"write\"}");
    SIM_CHECK(json_is_ok(beg), "db.tx_begin failed", seed, beg);
    char tx_tok[96] = "";
    SIM_CHECK(json_extract_str_from(beg, "lease", tx_tok, sizeof(tx_tok), NULL),
              "db.tx_begin missing lease token", seed, beg);
    rf_storage_free(beg);

    char ex_req[512];
    snprintf(ex_req, sizeof(ex_req),
             "{\"lease\":\"%s\",\"sql\":\"INSERT INTO orders(id,amount,note) "
             "VALUES(:id,:amount,:note)\",\"params\":{\"id\":\"aborted-%u\","
             "\"amount\":9999,\"note\":\"must-rollback\"},"
             "\"event\":{\"stream\":\"orders\",\"type\":\"created\","
             "\"entity_id\":\"aborted-%u\",\"payload\":{\"aborted\":true}}}",
             tx_tok, seed, seed);
    char *ex = rf_storage("db.tx_exec", ex_req);
    SIM_CHECK(json_is_ok(ex), "db.tx_exec failed inside write lease", seed, ex);
    rf_storage_free(ex);

    /* Simulate handler disconnect without db.tx_commit -> scope leave rolls back! */
    rf_storage_scope_leave(scope);
    rf_sched_finish_handler_job(&sim.sched, 1u);
    rf_sched_release_conn(&sim.sched);
    stats->aborted_write_leases++;

    int64_t after_abort =
        verify_durable_state(&sim, "after-aborted-write-lease", -1, NULL);
    SIM_CHECK(after_abort == pre_cut_head,
              "aborted write lease altered head_revision!", seed, NULL);
  }

  /* Verify pre-reboot scheduler metrics recorded admission drops + rewakes! */
  {
    rf_transport_metrics m_pre;
    rf_sched_snapshot_metrics(&sim.sched, &m_pre);
    SIM_CHECK(m_pre.drops[RF_DROP_MAX_JOBS] +
                      m_pre.drops[RF_DROP_MAX_CONNECTIONS] >=
                  1u,
              "scheduler metrics missed admission drop", seed, NULL);
    SIM_CHECK(m_pre.rev_immediate_rewakes_total >= 1u,
              "scheduler metrics missed immediate rewake", seed, NULL);
    SIM_CHECK(m_pre.late_completions_total >= 2u,
              "scheduler metrics missed late disconnect completions", seed,
              NULL);
  }

  /* 6. Power Cut Cycle A: tight cut window hitting BEFORE and AT WAL sync. */
  run_power_cut_cycle(&sim, 16u);

  /* 7. Post-recovery fresh command + second Power Cut Cycle B (wider window). */
  {
    int pidx = next_cmd(&sim);
    cmd_outcome oc =
        run_command_via_scheduler(&sim, pidx, false, -1, NULL, false, 0);
    SIM_CHECK(oc.admitted && oc.ok && !oc.replayed,
              "post-recovery fresh command failed", seed, sim.cmds[pidx].key);
    sim.cmds[pidx].state = CMD_ACKED;
    sim.cmds[pidx].expected_rev = oc.revision;
    sim.cmds[pidx].ever_committed = true;
  }
  run_power_cut_cycle(&sim, 40u);

  /* 8. Final post-recovery durable check + subscriber catch-up + clean shutdown. */
  int64_t final_head = verify_durable_state(&sim, "final", -1, NULL);
  verify_subscribers_caught_up(&sim, final_head);

  /* Verify metrics snapshot agrees with post-reboot scheduler accounting. */
  rf_transport_metrics m;
  rf_sched_snapshot_metrics(&sim.sched, &m);
  SIM_CHECK(m.streams_admitted_total >= (uint64_t)sim.sub_count &&
                m.handler_jobs_admitted_total >= 2u,
            "post-reboot scheduler metrics accounting mismatch", seed, NULL);

  shutdown_server(&sim);
  stats->seeds_run++;
}

int main(int argc, char **argv) {
  unsigned num_seeds = SIM_DEFAULT_SEEDS;
  if (argc > 1) {
    unsigned long parsed = strtoul(argv[1], NULL, 10);
    if (parsed >= 1 && parsed <= 10000) {
      num_seeds = (unsigned)parsed;
    }
  }

  rf_sim_disk live = {0}, frozen = {0}, base = {0};
  sqlite3_vfs vfs = rf_sim_make_vfs(SIM_VFS_NAME, &live);
  assert(sqlite3_vfs_register(&vfs, 0) == SQLITE_OK);

  uv_os_setenv("ROC_WEB_DB", SIM_DB_URI);
  uv_os_setenv("ROC_WEB_DB_SYNCHRONOUS", "FULL");
  uv_os_setenv("ROC_WEB_DB_MAX_READERS", "2");
  uv_os_setenv("ROC_WEB_DB_MAX_READ_WAITERS", "32");
  uv_os_setenv("ROC_WEB_DB_READ_WAIT_MS", "5000");
  uv_os_setenv("ROC_WEB_DB_MAX_WRITE_WAITERS", "32");
  uv_os_setenv("ROC_WEB_DB_WRITE_WAIT_MS", "5000");
  uv_os_setenv("ROC_WEB_DB_MAX_STMT_MS", "5000");

  /* Initialize base database schema once via REAL native/storage.c db.migrate! */
  char *mig = rf_storage(
      "db.migrate",
      "{\"migrations\":[{\"version\":1,\"name\":\"001_orders\","
      "\"checksum\":\"sim-orders-v1\",\"statements\":["
      "\"CREATE TABLE orders(id TEXT PRIMARY KEY, amount INTEGER NOT NULL, "
      "note TEXT NOT NULL) STRICT\""
      "]}]}");
  assert(mig != NULL && json_is_ok(mig));
  rf_storage_free(mig);

  char *cur = rf_storage("db.cursor", "{}");
  assert(cur != NULL && json_is_ok(cur));
  char base_epoch[64] = "";
  assert(json_extract_str_from(cur, "epoch", base_epoch, sizeof(base_epoch),
                               NULL));
  rf_storage_free(cur);

  /* Cleanly shut down and snapshot durable base image (including directory metadata). */
  rf_storage_shutdown();
  assert_disk_handles_closed(&live, 0);
  rf_sim_disk_sync_all(&live);
  rf_sim_disk_snapshot(&live, &base);

  sim_stats stats;
  memset(&stats, 0, sizeof(stats));

  for (unsigned seed = 1; seed <= num_seeds; seed++) {
    run_seed(seed, &base, &live, &frozen, base_epoch, &stats);
  }

  /* Prove non-trivial coverage of EVERY simulated fault & recovery branch! */
  assert(stats.seeds_run == num_seeds);
  assert(stats.power_cuts_before_sync > 0);
  assert(stats.power_cuts_after_sync > 0);
  assert(stats.power_cuts_before_sync + stats.power_cuts_after_sync ==
         stats.power_cuts_total);
  assert(stats.post_cut_replays == stats.power_cuts_after_sync);
  assert(stats.post_cut_fresh_commits == stats.power_cuts_before_sync);
  assert(stats.disconnect_replays == num_seeds);
  assert(stats.conflict_rejections == num_seeds * 3u);
  assert(stats.transient_io_rollbacks == num_seeds);
  assert(stats.admission_drops_jobs + stats.admission_drops_conns >= num_seeds);
  assert(stats.commit_wakes > 0);
  assert(stats.immediate_rewakes >= num_seeds);
  assert(stats.aborted_write_leases == num_seeds);
  assert(stats.subscriber_events_delivered > 0);

  printf("Integrated scheduler+storage+VFS simulation passed (%llu seeds): "
         "commits=%llu cuts=%llu (before_sync=%llu after_sync=%llu) "
         "post_cut_replays=%llu post_cut_fresh=%llu disconnect_replays=%llu "
         "conflicts_denied=%llu io_rollbacks=%llu aborted_leases=%llu "
         "admission_drops=%llu commit_wakes=%llu immediate_rewakes=%llu "
         "events_delivered=%llu.\n",
         (unsigned long long)stats.seeds_run,
         (unsigned long long)stats.commands_committed,
         (unsigned long long)stats.power_cuts_total,
         (unsigned long long)stats.power_cuts_before_sync,
         (unsigned long long)stats.power_cuts_after_sync,
         (unsigned long long)stats.post_cut_replays,
         (unsigned long long)stats.post_cut_fresh_commits,
         (unsigned long long)stats.disconnect_replays,
         (unsigned long long)stats.conflict_rejections,
         (unsigned long long)stats.transient_io_rollbacks,
         (unsigned long long)stats.aborted_write_leases,
         (unsigned long long)(stats.admission_drops_jobs +
                              stats.admission_drops_conns),
         (unsigned long long)stats.commit_wakes,
         (unsigned long long)stats.immediate_rewakes,
         (unsigned long long)stats.subscriber_events_delivered);

  sqlite3_vfs_unregister(&vfs);
  rf_sim_disk_reset(&live);
  rf_sim_disk_reset(&frozen);
  rf_sim_disk_reset(&base);
  return 0;
}
