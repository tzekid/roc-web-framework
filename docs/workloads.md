# Workload Measurements

The approval benchmark measures interactive reads and writes with the server pinned to one logical CPU. The analytics benchmark measures durable ingest and delivery to 2,000 subscribers. The release measurements appear at the end of this guide. The follow-up compares both binaries on the same machines and records individual WAL syncs. [Durable latency study](durable-latency.md)

## Ownership & Files

| File | Role |
| --- | --- |
| `bench/analytics/db/schema.sql` | STRICT SQLite schema (`analytics_events`, `ingest_batches`, `console_commands`) for the analytics application. |
| `bench/analytics/generated/Database.roc` | Generated schema loader invoked in `init!`. |
| `bench/analytics/main.roc` | Roc web application implementing bounded batch `Db.ingest!`, interactive `Db.command!`, durable SSE console streams (`GET /events`), and SQLite persistence verification (`GET /summary`). |
| `bench/analytics/main.go` | Loopback-only load and fan-out harness launching a local compiled server child on `127.0.0.1:0`. |
| `bench/approvals/main.go` | Loopback-only fixed-arrival-rate approval queue harness supporting Linux single-CPU child pinning (`-pin-cpu`) and SQLite WAL durability selection (`-synchronous FULL\|NORMAL`). |
| `.github/workflows/workload.yml` | Isolated `workflow_dispatch` GitHub Actions workflow measuring pinned one-vCPU approval runs (`FULL` and `NORMAL` separately) and the 2,000-stream analytics stretch workload on `ubuntu-24.04`. |

## Loopback-Only Fixture Contract

Both `bench/analytics/main.go` and `bench/approvals/main.go` enforce local child execution strictly on loopback:

- `-server` must resolve to an existing regular executable file on the local filesystem; URLs and remote hosts are rejected.
- Every child server is launched with `ROC_WEB_ADDRESS=127.0.0.1`, `ROC_WEB_PORT=0`, and a disposable per-run SQLite file in a temporary directory.
- Clients connect exclusively to `http://127.0.0.1:<port>` parsed from the child's `LISTEN <port>` stdout line and terminate the child cleanly with `SIGTERM` before exiting.

---

## 1. Analytics Stretch Workload (`bench/analytics/`)

### Application Structure (`bench/analytics/main.roc`)

- **`POST /ingest` (bounded batch `Db.ingest!`)**: Parses and validates a JSON batch (`1..1000` logical events with `seq`, `metric`, `value`, `ts_ns`), sums values in Roc, records `accepted_ns` via `Effects.time_now!`, and submits a single atomic transaction through `Db.ingest!` (the lower-priority bounded background writer lane in `native/data_lane.c`, capped at 16 queued batches). Each transaction inserts every logical event as an individual row into `analytics_events` via `json_each`, inserts the batch rollup into `ingest_batches`, and appends one timestamped rollup event to `_rf_events` on stream `"analytics"` with scoped idempotency (`analytics/ingest`). Writer-lane saturation or timeouts return HTTP `503` with `Retry-After: 1`.
- **`POST /commands` (interactive `Db.command!`)**: Validates an interactive console command (`id`, `action`, `target`, `value`) and commits it atomically into `console_commands` plus one timestamped event in `_rf_events` on stream `"analytics"` through `Db.command!` (the higher-priority urgent writer lane, preempting queued `Db.ingest!` batches up to 4:1).
- **`GET /events` (durable SSE analytics console)**: Uses `Sse.unfold!` over `db.events` with `Sse.Wake.OnRevision(15000)` (`RF_WAIT_REVISION`, zero idle polling and zero worker threads held while parked). Streams accept cursor resumption via `Last-Event-ID` or `?after=<epoch>:<revision>`, emit an initial `ready` frame, surface `gap` and `reset` frames explicitly, and return `Wake.Immediately` only when `has_more` is true.
- **`GET /summary` and `GET /`**: Query durable SQLite counts across `analytics_events`, `ingest_batches`, and `console_commands` alongside the current database cursor so the harness verifies post-run durability directly against SQLite.

### Distinguishing Logical Throughput, Durable Events, Fan-Out, and Coalescing

Analytics receipts separate these quantities explicitly so aggregate numbers are never conflated with wire-level deliveries:

| Quantity | Receipt Field(s) | Definition |
| --- | --- | --- |
| **Logical data throughput** | `logical_throughput.offered_logical_events_per_sec`, `achieved_logical_events_per_sec`, `verified_sqlite_event_rows` | Individual logical analytics event rows durably inserted into `analytics_events` via bounded batch `Db.ingest!`, reconciled post-run against SQLite `COUNT(*)`. |
| **Interactive command rate** | `interactive_commands.offered_rps`, `achieved_rps`, `command_latency_ms` | Concurrent interactive mutations committed via `Db.command!` on the urgent writer lane. |
| **Durable commit events** | `durable_events.total_committed`, `durable_events_per_sec`, `logical_events_per_batch_event` | Rows committed to `_rf_events` (1 rollup event per `Db.ingest!` batch + 1 event per `Db.command!`). |
| **Wire-level SSE fan-out** | `fanout.sse_frames_delivered_total`, `sse_frames_per_sec`, `sse_wire_mb_per_sec` | Actual SSE `update` frames and bytes transmitted across all concurrent console streams. |
| **Durable-event fan-out** | `fanout.durable_event_deliveries_total`, `durable_event_deliveries_per_sec` | Total `(stream, durable_event)` deliveries (`sum(coalesced)` across all received frames; equals `streams * durable_events.total_committed` when zero gaps occur). |
| **Logical-event fan-out** | `fanout.logical_event_fanout_total`, `logical_event_fanout_per_sec` | Aggregate logical events represented by delivered batch rollup frames (`sum(frame.logical_events)` across streams). Not raw wire frames. |
| **Stream-side coalescing** | `coalescing.average_revisions_per_frame`, `max_revisions_per_frame`, `coalesced_frame_ratio` | Natural coalescing when a woken stream in the FIFO `pull_ready` queue fetches multiple newly committed `_rf_events` rows in one `db.events` read (`limit=64`) and emits one SSE `update` frame listing every covered revision in `revs`. |

### Latency, Error, and Gap Measurement

- **Command latencies**: Open-loop (scheduled-arrival) latencies (`p50`, `p95`, `p99`, `p999`, `max`) for both `POST /ingest` batches and `POST /commands` interactive writes, plus full HTTP status distributions.
- **Commit-to-client receipt latency**: Reported from two complementary clocks so coalescing cannot obscure lag:
  - `receipt_latency.commit_to_client_{all,ingest,interactive}_ms`: Post-commit `commit_unix_ns` (captured immediately after `Db.ingest!`/`Db.command!` returns) to client SSE frame receipt across **every individual `(stream, revision)` pair**, unpacking every revision inside coalesced frames.
  - `receipt_latency.durable_created_to_client_{oldest,newest}_ms`: Measured directly from `_rf_events.created_at` (millisecond UTC stamped inside the SQLite transaction prior to `COMMIT`) embedded in every SSE frame (`first_created_at` for worst-case staleness in a coalesced frame; `last_created_at` for newest-event freshness).
- **Errors and gaps**: Every stream enforces strict monotonic revision continuity (`revs`) and reports `ingest_errors`, `interactive_errors`, `sse_connect_errors`, `sse_stream_errors`, `sse_parse_errors`, `sse_gap_events`, `sse_reset_events`, `sse_unexplained_revision_gaps`, `sse_duplicate_or_out_of_order`, `sse_incomplete_streams`, and `sqlite_durability_verified`.

### Local Commands

```sh
./web build bench/analytics/main.roc -o .build/analytics

# Small complete local case (200 H2 SSE streams, 2k logical events/s, 10 interactive RPS, 5s)
go run bench/analytics/main.go \
  -server .build/analytics \
  -streams 200 -sse-mode h2 -streams-per-conn 100 \
  -logical-rate 2000 -batch-size 200 -interactive-rate 10 \
  -seconds 5 -drain-seconds 10 -synchronous FULL -fail-on-errors \
  -output .build/analytics-small-local.json

# Full named stretch parameters (2,000 H2 SSE streams, 10k logical events/s, 20 interactive RPS)
go run bench/analytics/main.go \
  -server .build/analytics \
  -streams 2000 -sse-mode h2 -streams-per-conn 100 \
  -logical-rate 10000 -batch-size 250 -interactive-rate 20 \
  -seconds 10 -drain-seconds 15 -jobs 64 -readers 16 -synchronous FULL \
  -output .build/analytics-stretch-local-2000.json
```

### Observed Local Receipts (`darwin/arm64`, 8 CPUs, Unpinned, `FULL` SQLite Durability)

| Case | Streams (Connected / Caught Up) | Logical Rate (Achieved / Offered) | Interactive Rate (Achieved / Offered) | Ingest Batch p50 / p99 | Interactive Cmd p50 / p99 | Commit-to-Client p50 / p99 | Durable `created_at` Oldest / Newest p99 | Wire SSE Frames/s | Durable Deliveries/s | Coalescing (Avg / Max rev/frame) | Errors / Gaps | Peak RSS |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Small local (`5s`, batch 200) | 200 / 200 (2 H2 conns) | 1,999.6 / 2,000 ev/s (`10,020` rows verified) | 10.0 / 10 req/s | 6.41 / 14.49 ms | 3.75 / 11.99 ms | 3.57 / 12.98 ms (`20,000` pairs) | 16.42 / 14.66 ms | 2,558.1 /s | 3,999.1 /s | 1.56 / 2 | 0 / 0 | 16.5 MiB |
| Full stretch local (`10s`, batch 250) | 2,000 / 2,000 (20 H2 conns) | 9,999.98 / 10,000 ev/s (`100,020` rows verified) | 20.0 / 20 req/s | 9.14 / 94.17 ms | 7.16 / 78.85 ms | 80.59 / 561.39 ms (`1,200,000` pairs) | 667.06 / 61.14 ms | 12,234.4 /s (`5.03 MiB/s`) | 119,009.8 /s | 9.73 / 48 (`99.5%` coalesced) | 0 / 0 | 133.9 MiB |

In the 10-second 2,000-stream run, logical-event fan-out represented `200,000,000` `(stream, logical_event)` items (`19.83M/s`), delivered over `123,362` actual wire SSE frames (`12,234.4 frames/s`) covering `1,200,000` durable `(stream, revision)` deliveries with zero drops, zero gaps, and clean exit code `0` (`drain = 83 ms`, server CPU `20.31s` user + `3.75s` sys across 8 host CPUs).

---

## 2. Interactive Approval Queue (`bench/approvals/main.go`)

### Single-CPU Pinning and Matched `FULL` / `NORMAL` SQLite Durability Modes

- **Server-only CPU pinning (`-pin-cpu`)**: On Linux, `-pin-cpu auto` reads `/proc/self/status` (`Cpus_allowed_list`), selects the first available CPU in the runner's allowed set, launches **only** the owned server child under `taskset -c <cpu>`, and verifies `/proc/<pid>/status` (`Cpus_allowed_list`) matches that single CPU. The external Go load generator remains unpinned across all available runner CPUs (`generator_cpu_pinned: false`). On non-Linux hosts such as macOS, specifying `-pin-cpu` exits with status `2` rather than simulating pinning.
- **Durability modes (`-synchronous FULL|NORMAL` / `ROC_WEB_DB_SYNCHRONOUS`)**: `native/storage.c` configures WAL mode with `ROC_WEB_DB_SYNCHRONOUS=FULL|NORMAL` (default `FULL`), reads back `PRAGMA synchronous` (`2` for `FULL`, `1` for `NORMAL`), and rejects any invalid value or read-back mismatch before accepting storage work. Both `bench/approvals/main.go` and `bench/analytics/main.go` accept `-synchronous FULL|NORMAL` (falling back to inherited `ROC_WEB_DB_SYNCHRONOUS`, then `FULL`), pass an explicit deduplicated `ROC_WEB_DB_SYNCHRONOUS` into the child server, fail fast on warmup errors, and label every receipt with:
  - `profile` (explicitly naming `FULL` or `NORMAL` SQLite durability)
  - `sqlite_synchronous` (`"FULL"` or `"NORMAL"`)
  - `sqlite_synchronous_env` (`"ROC_WEB_DB_SYNCHRONOUS=FULL"` or `"ROC_WEB_DB_SYNCHRONOUS=NORMAL"`)
  - `sqlite_synchronous_pragma_value` (`2` or `1`)
  - `sqlite_synchronous_verified_by_writer` (`true`)
  - `kernel_release`, `cpu_model`, and `server.cpu_utilization_of_one_vcpu` (on Linux runners, allowing direct hardware-match auditing across split jobs)
- **Split matched 1-vCPU qualification**: `.github/workflows/workload.yml` runs `Approvals 1-vCPU (FULL)` and `Approvals 1-vCPU (NORMAL)` as separate isolated matrix jobs (`strategy.matrix.synchronous: [FULL, NORMAL]`) using the exact same compiled `approvals-binary`, offered rate (`500` RPS), duration (`20s`), and `-pin-cpu auto`, emitting separate receipts (`approvals-1vcpu-FULL.json` and `approvals-1vcpu-NORMAL.json`) and artifacts (`approvals-1vcpu-FULL` and `approvals-1vcpu-NORMAL`).

### Observed Local Baseline Checks (`darwin/arm64`, 8 CPUs, **Unpinned**)

These local macOS checks validate the approval binary, warmup verification, and receipt labeling across both `ROC_WEB_DB_SYNCHRONOUS` modes (including env inheritance without `-synchronous` and server rejection of invalid `ROC_WEB_DB_SYNCHRONOUS=INVALID_MODE`); they are **unpinned** and are **not** 1-vCPU evidence:

| Durability (`PRAGMA synchronous`) | Host / Pinning | Offered / Achieved RPS | Duration | All p50 / p95 / p99 | Reads p50 / p99 | Writes p50 / p99 | Errors | Server CPU (1-vCPU util.) | Peak RSS |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `FULL` (`2`) | `darwin/arm64` (8 CPUs, unpinned) | 500 / 499.96 | 3 s (`1,500` reqs) | 0.79 / 15.55 / 79.87 ms | 0.75 / 78.08 ms | 1.27 / 70.69 ms | 0 | 0.45s + 0.17s (`20.6%`) | 15.2 MiB |
| `NORMAL` (`1`) | `darwin/arm64` (8 CPUs, unpinned) | 500 / 499.96 | 3 s (`1,500` reqs) | 0.82 / 1.39 / 2.08 ms | 0.81 / 1.75 ms | 1.17 / 3.59 ms | 0 | 0.50s + 0.17s (`22.3%`) | 14.2 MiB |

---

## 3. Isolated GitHub Actions Workflow (`.github/workflows/workload.yml`)

`.github/workflows/workload.yml` is a dedicated `workflow_dispatch` workflow separated from CI unit checks and idle capacity runs:

1. **`build` (`ubuntu-24.04`)**: Installs pinned toolchains and builds `examples/approvals/main.roc` and `bench/analytics/main.roc` with `--baseline` for cross-runner x86-64 ISA portability, uploading both binaries as artifacts.
2. **`approvals-1vcpu` (`ubuntu-24.04`, matrix `synchronous: [FULL, NORMAL]`)**: Runs `FULL` and `NORMAL` on separate fresh isolated runners using `bench/approvals/main.go -rate 500 -seconds 20 -pin-cpu auto -synchronous <mode>`, pinning only the owned child server to one available CPU while leaving the Go load generator unpinned.
3. **`analytics-stretch` (`ubuntu-24.04`)**: Runs `bench/analytics/main.go` on a dedicated fresh runner with `2000` H2 SSE streams (`100` streams/conn), `10000` offered logical events/s (`batch-size 250`), `20` offered interactive writes/s, `15s` timed window, `15s` drain, `ROC_WEB_JOBS=64`, `ROC_WEB_DB_MAX_READERS=16`, and `PRAGMA synchronous = FULL` by default.

All measurement jobs upload their JSON receipts and stdout/stderr logs with `if: always()`.

---

## Measured Linux results

At revision `8d91010`, the reference approval queue served 10,000 scheduled requests per durability setting on a single logical CPU with a separate unpinned load generator. FULL reached 499.99 successful requests/s and 1.60 ms p99. NORMAL reached 499.99/s and 1.41 ms p99. Both completed without errors. An earlier FULL run shed 308 requests, and its repeat shed 354. Between the runs, the host moved passive WAL checkpoints off the writer and increased the minimum application worker count. Runner storage and hardware also varied, so these runs cannot isolate the contribution of either change.

The four-CPU analytics run durably wrote 9,999.8 logical events/s while serving 2,000 subscribers. Interactive command p99 was 9.01 ms. Commit-return-to-client p99 was 32.59 ms. The latter interval begins at the server timestamp recorded immediately after the database command returned. The client separately checked durable revisions and reported gaps, duplicates and delivery counts.

[Earlier run](../bench/results/linux-mixed-initial.json) · [Qualification results](../bench/results/linux-mixed-qualification.json) · [Hosted jobs](https://github.com/tzekid/roc-web-framework/actions/runs/46564710659)

At release implementation `922a200`, a second measurement delivered all expected revisions at 9,999.6 logical events/s. The observed interactive p99 was 156.21 ms and delivery p99 was 51.97 ms. Both exceeded their stretch thresholds. The single-CPU FULL approval run again passed at 1.61 ms p99 and zero errors. [Release receipts](../bench/results/v0.1.0-linux.json)

A repeat on the same release code again served 500 approval requests/s with no errors. FULL approval p99 was 70.45 ms and NORMAL p99 was 1.38 ms. Analytics achieved 9,999.3 logical events/s with all 2,000 subscribers caught up, 7.20 ms interactive p99 and 30.73 ms delivery p99. Both runs are in the raw receipt file. [Repeat workflow](https://github.com/tzekid/roc-web-framework/actions/runs/46567550710)
