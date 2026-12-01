# Background Jobs (`Jobs`)

`platform/Jobs.roc` provides an opt-in, bounded, in-process scheduler for repeating effectful Roc callbacks while no HTTP request is running (for example, publishing durable revisions with `Live.publish!` or committing `Db.command!` batches on a schedule).

Existing applications that do not import or call `Jobs` are completely unchanged: zero background threads are spawned and `program = { init!, respond!, shutdown! }` keeps the same signature.

## Public Roc API (`pf.Jobs`)

Register jobs exclusively inside `init!`:

```roc
app [Context, program] { pf: platform "../../platform/main.roc" }
import pf.Jobs
import pf.Live
import pf.Web

init! : () => Try(Context, [InitFailed(Str)])
init! = || {
	Jobs.every!("heartbeat", 1000, || Live.publish!("feed", "heartbeat", "ok"))?

	Jobs.repeat!(
		"publisher",
		0,
		1.U64,
		|seq| {
			Live.publish!("feed", "tick", "seq-${seq.to_str()}") ? |_| "publish failed"
			Ok(Continue({ state: seq + 1, delay_ms: 500 }))
		},
	)?

	Ok({})
}
```

### Functions & Types

- `Jobs.every! : Str, U64, (() => Try({}, err)) => Try({}, [InitFailed(Str)])`
  - Fixed-interval repeating effectful callback. `interval_ms` must be in `10 ..= 86_400_000` (10 ms to 24 h). First run occurs after `interval_ms`.
- `Jobs.repeat! : Str, U64, state, (state => Try(Step(state), err)) => Try({}, [InitFailed(Str)])`
  - Stateful repeating effectful callback (affine state retention modeled after `Sse.unfold!`). `initial_delay_ms` must be in `0 ..= 86_400_000`.
  - `Step(state) := [Continue({ state : state, delay_ms : U64 }), Stop]`
    - `Continue`: updates state, resets the consecutive error counter to `0`, and schedules the next execution after `delay_ms` (`10 ..= 86_400_000`).
    - `Stop`: cleanly retires this job with no further runs.
- Constants: `Jobs.max_jobs` (`16`), `Jobs.min_delay_ms` (`10`), `Jobs.max_delay_ms` (`86400000`), `Jobs.max_consecutive_errors` (`5`).

## Runtime Bounds & Safety Contracts

| Guarantee | Behavior |
| --- | --- |
| **Opt-in & zero overhead** | Apps registering 0 jobs allocate no runner and spawn 0 threads. |
| **Init-only registration** | Calling `Jobs.every!` or `Jobs.repeat!` outside `init!` (such as in `respond!` or inside a job callback) immediately drops the callback handle and returns `Err(InitFailed(...))`. |
| **Finite caps** | At most `16` uniquely named jobs per generation (`1..64` UTF-8 bytes, no control characters), executed on at most `min(job_count, 4)` dedicated `libuv` worker threads. Each job is strictly single-flight (non-reentrant). |
| **Off network event loop** | Callbacks never run on the `libuv` transport loop; slow effects or database commands cannot stall HTTP/1.1, HTTP/2, or SSE I/O. Durable commits (`Live.publish!`, `db.command`, `db.ingest`) automatically call `rf_notify_commit()` to wake parked `Live.revisions!` SSE subscribers. |
| **Migration rehearsal** | Under `ROC_WEB_REHEARSE=1`, `Jobs.*` validates names, counts, and delay bounds during `init!`, then immediately discards all staged handles without starting threads or executing any callback. |
| **Failed `init!`** | If `init!` returns `Err(InitFailed(...))` after registering one or more jobs, all staged handles are dropped via `rf_roc_drop_job` and freed before returning. No threads are started and no callbacks run. |
| **Bounded errors & delays** | Callback `Err(...)` values and out-of-range runtime `delay_ms` values log a single sanitized line (control chars normalized, truncated to 511 bytes) and retry the preserved state with bounded exponential backoff (capped at `max(60_000, base_delay_ms)` and `<= 86_400_000` ms). After `5` consecutive errors, the job stops permanently and drops its handle; sibling jobs and HTTP traffic continue unaffected. |
| **Generation retirement (`web dev`)** | On live reload, the previous generation's background runner is stopped and all worker threads are synchronously joined and handles dropped before `rf_generation_unref` completes and before the new generation's jobs start. Zero old-generation callbacks execute after retirement. |
| **Graceful drain** | On `SIGTERM`/`SIGINT`/`SIGBREAK` or `Web.stop_after!`, `on_drain` immediately signals all job workers (non-blocking) to stop scheduling new ticks; `rf_generation_stop()` synchronously joins any in-flight tick, drops remaining handles, and runs `program.shutdown!` before closing SQLite and effect pools. Process shutdown remains bounded by `ROC_WEB_SHUTDOWN_MS`. |

## Architecture & Files

- `platform/Jobs.roc` — Public Roc module (`Jobs.every!`, `Jobs.repeat!`, `Step`, constants).
- `platform/Host.roc`, `platform/main.roc`, `native/roc_platform_abi.zig` — Opaque `Host.Job` / `Host.JobStep` ABI (`rf_roc_schedule`, `rf_roc_run_job`, `rf_roc_drop_job`), regenerated with `python3 tools/glue.py`.
- `native/jobs.c` — Portable C11 + `libuv` bounded scheduler (`rf_jobs_create`, `rf_jobs_register`, `rf_jobs_start`, `rf_jobs_begin_drain`, `rf_jobs_stop`, `rf_jobs_destroy`).
- `native/host.zig`, `native/generation.c` — Staged init ownership, rehearsal suppression, drain hook, and synchronous generation retirement.
- `tests/fixtures/jobs/main.roc`, `tests/jobs.py`, `tests/jobs_native_test.c` — Compiled integration fixture, real E2E suite, and native ASan/UBSan/TSan scheduler suite.
