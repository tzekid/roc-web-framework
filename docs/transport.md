# Native HTTP/1.1, HTTP/2, and TLS Transport

This document describes the native C network transport implementing `native/rf.h`, its streaming and wake-on-publication contract, backpressure and timeout semantics, Windows/POSIX portability constraints, and closed-loop local capacity calibration.

## Ownership & Files

| File | Role |
| --- | --- |
| `native/rf.h` | Public C ABI boundary (`rf_serve`, `rf_response_free`, `rf_wake_epoch`, `rf_notify_commit`, `rf_config`, `rf_producer`, `rf_observer`). |
| `native/scheduler.zig` | Compiled Zig deterministic admission and stream scheduler state machine (connection/job/stream caps, handler-slot reservation, FIFO pull-ready fairness, `RF_WAIT_REVISION` lost-wake checks, cancel/close/late-completion handling, bounded finite-enum OpenMetrics exposition, and a 1,000-seed simulation). |
| `native/transport_scheduler.h` | C ABI header matching `native/scheduler.zig` (`rf_scheduler`, `rf_sched_stream`, `rf_transport_metrics`, `rf_sched_*`, and thread-safe `rf_transport_metrics_snapshot` / `rf_transport_metrics_format`). |
| `native/transport_internal.h` | Shared reactor, sans-I/O protocol driver structs, bounded worker pool, terminal codes, and default timeout constants. |
| `native/transport.c` | `rf_serve` event loop (`uv_loop_t`), IPv4/IPv6 listener (`port 0` emits flushed `LISTEN <port>\n`), double-buffered outbound wire writer, `RF_WAIT` timers, `rf_wake_epoch`/`rf_notify_commit`/`rf_request_stop` coalesced wakeup, sweep timeouts, `cfg->configure_tls` hook, and graceful `SIGINT`/`SIGTERM`/`SIGBREAK` drain delegating policy to `native/scheduler.zig`. |
| `native/transport_jobs.c` | `rf_response_free` (idempotent, frees headers, body, and closes/frees `rf_producer`), dedicated bounded worker thread pool (`uv_thread_t`/`uv_mutex_t`/`uv_cond_t`/`uv_async_t`), binary-safe buffers, and RFC 9110 header validation. |
| `native/transport_h1.c` | Sans-I/O HTTP/1.x engine (`llhttp`): binary bodies, chunked transfer encoding, `Expect: 100-continue`, keep-alive + pipelining (`HPE_PAUSED`), `413`/`431`/`408`/`503` responses, fixed and chunked `rf_producer` streaming, and `HEAD` zero-pull handling. |
| `native/transport_h2.c` | Sans-I/O HTTP/2 engine (`nghttp2` `_2` interfaces): h2c prior knowledge and TLS ALPN `h2`, concurrent streams, `:authority` to `host` fallback, response header lowercasing and RFC 9113 hop-by-hop stripping, `NGHTTP2_ERR_DEFERRED`/`nghttp2_session_resume_data` streaming, flow-control backpressure, and graceful `GOAWAY`. |
| `native/transport_tls.c` | OpenSSL memory-BIO sans-I/O TLS 1.2+ engine with ALPN (`h2`, `http/1.1`, HTTP/1.1 fallback when no ALPN is negotiated) and clean `close_notify` shutdown. |
| `tests/transport_test_server.c` | Standalone C handler binary exercising binary echo, slow jobs, large payloads, fixed/SSE/error/revision producers, `configure_tls`, `rf_observer`, `/metrics`, and `/upload` staging handlers. |
| `tests/transport_e2e.py` | 15-suite end-to-end test runner (links production `native/scheduler.zig` and `native/upload.c` into ASan/UBSan, TSan, and `-O2` binaries with `-DNGHTTP2_NO_SSIZE_T`, runs macOS `leaks --atExit`, runs the 1,000-seed Zig simulation, and verifies live `/metrics` and off-loop H1/H2 upload staging). |
| `tests/capacity.py` | Loopback-only closed-loop capacity runner (launches a local server binary on `127.0.0.1:0` with declared budgets and checks achieved counts, RSS, open FDs, probe latency, publication fan-out, and resource recovery). |

---

## 1. Architecture & Protocol Selection

The transport combines a single-threaded `libuv` reactor with sans-I/O protocol engines and a dedicated bounded worker thread pool:

- **Plaintext (`certificate == NULL`)**: New connections enter `RF_PROTO_DETECT` and match incoming bytes incrementally against the 24-byte HTTP/2 client connection preface (`PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n`). Exact matches enter HTTP/2 (`h2c` prior knowledge); any diverging byte switches immediately to `llhttp` HTTP/1.x and replays buffered bytes without copy loss.
- **TLS (`certificate != NULL && private_key != NULL`)**: OpenSSL runs over non-blocking memory BIOs (`BIO_s_mem()` with `BIO_set_mem_eof_return(..., -1)`). If `cfg->configure_tls` is non-NULL, the transport invokes `cfg->configure_tls(ssl_ctx)` right after creating the `SSL_CTX`, preserving certificate callback attachment for live certificate reload and ACME staging/production rotation. ALPN prefers `h2`, falls back to `http/1.1`, and defaults to HTTP/1.1 when a client offers no ALPN extension.
- **Windows MSVC / Portable C11**: All HTTP/2 calls strictly use `nghttp2` `_2` interfaces (`nghttp2_ssize`, `nghttp2_data_provider2`, `nghttp2_submit_response2`, `nghttp2_session_mem_send2`, `nghttp2_session_mem_recv2`) with no legacy `ssize_t` signatures, verified by compiling with `-DNGHTTP2_NO_SSIZE_T`. `<uv.h>` is included before OpenSSL headers so `winsock2.h` precedes `windows.h`. Process-wide wake state uses `uv_once_t`/`uv_mutex_t` rather than compiler-specific atomics, and Windows graceful stop hooks `SIGINT` and `SIGBREAK`.

---

## 2. Bounded Jobs, Response Lifetime & Observability

### Off-Loop Execution & Fairness

`rf_handler` and `rf_producer.pull` never run on the `libuv` event loop thread. Both use a bounded worker pool. Its default size is `min(max_jobs, clamp(uv_available_parallelism(), 8, 16))`. When almost every worker is waiting on the durable writer, the pool can start additional workers, up to `min(max_jobs, 32)` total. Those workers run callbacks only while the waits leave room for more work. Setting `ROC_WEB_WORKERS` fixes the thread count.

- Total in-flight worker jobs (handlers + producer pulls) never exceed `cfg->max_jobs` (default `64`).
- Concurrent producer pull jobs are bounded to `max_pull_jobs` (`max_jobs - max(1, max_jobs / 4)` for `max_jobs > 4`, `max_jobs - 1` for `2..4`, `1` for `1`), with a further cap of three pulls per base worker. This reserves admission slots for incoming HTTP requests during a large SSE wake.
- Streams ready to pull wait in a zero-allocation intrusive FIFO queue (`pull_ready_head`/`pull_ready_tail`) drained on job completion for fair round-robin progress.
- Total simultaneously open streaming producers are bounded by `max_active_producers` (default `max_connections`, or `max_connections * 4` when `max_connections < 64`; overrideable via `RF_MAX_STREAMS`). Excess streams receive `503 Service Unavailable`.

### Ownership & Safe Teardown (`rf_response_free` / `uv_close`)

- `rf_response_free(rf_response *res)` frees `body.ptr`, each header's `name.ptr`/`value.ptr`, `headers`, invokes `producer->close(producer->context)`, frees `producer`, and zeroes all fields so repeated or `NULL` calls are safe no-ops.
- While a producer pull job is running on a worker thread, exclusive ownership of `rf_producer *` is moved onto the `rf_job` (leaving `response.producer = NULL` on the connection/stream). If the peer disconnects or sends `RST_STREAM` mid-pull, the connection/stream cleans up immediately without touching `producer->context`; `producer->close()` runs on the event loop only after the in-flight `pull()` returns.
- Each connection embeds a single `uv_write_t` and double-buffers `wire_out` / `wire_inflight`. An `rf_conn` is freed only when both `tcp_closed == true` (after `uv_close` completes) and `pending_jobs == 0`.
- `RF_WAIT` and `RF_WAIT_REVISION` heartbeat timers use detached heap-owned `rf_wait_timer` wrappers tracked by `open_wait_timers`, guaranteeing safe `uv_timer_stop` + `uv_close` before `uv_loop_close`.

### Deterministic Zig Admission & Stream Scheduler (`native/scheduler.zig`)

Admission and stream scheduling policy is extracted from the libuv/llhttp/nghttp2/OpenSSL I/O shell into `native/scheduler.zig` (`native/transport_scheduler.h`). The production C event loop calls the exact same compiled `rf_sched_*` functions exercised by the 1,000-seed deterministic simulation (`zig test native/scheduler.zig`):

- **Explicit stream states**: Each H1 or H2 streaming producer embeds a single zero-allocation intrusive `rf_sched_stream` node transitioning through `inactive`, `idle`, `queued`, `pulling`, `waiting_timer`, `waiting_rev`, `eof`, and `closed`.
- **Single-source policy**: Connection admission (`rf_sched_admit_conn`), handler/pull job admission & handler-slot reservation (`rf_sched_admit_handler_job`, `rf_sched_pop_ready_pull`, `rf_sched_admit_pull_job`), stream admission (`rf_sched_stream_admit`), `RF_WAIT_REVISION` lost-wake checks (`rf_sched_stream_on_pull_result`), commit-wake fan-out (`rf_sched_on_commit_wake`), timer fire/ignore (`rf_sched_stream_on_timer`), idempotent close/cancel (`rf_sched_stream_close`), and late completion accounting (`rf_sched_finish_handler_job(..., 1)`, `rf_sched_pull_complete_orphaned`) all execute inside `native/scheduler.zig`.
- **1,000-seed simulation**: `zig test native/scheduler.zig` drives 1,000 randomized seeds across randomized connection/job/stream caps, enqueue, `RF_WAIT`, `RF_WAIT_REVISION` + lost-wake races, `rf_notify_commit` timer isolation, backpressure deferral, cancel/close from every state, orphaned/late completions, and graceful shutdown drain, asserting full list/counter/high-water/fairness/histogram invariants after every step.

### Bounded Finite-Enum Transport Metrics (`/metrics`)

The scheduler mirrors its metrics to a lock-free atomic snapshot table (`std.atomic.Value(u64)` with `.monotonic` ordering) reachable safely from worker-thread `/metrics` handlers via `rf_transport_metrics_snapshot()` and `rf_transport_metrics_format(buf, cap, include_eof)` (`application/openmetrics-text; version=1.0.0; charset=utf-8`):

- **Active & high-water gauges**: `roc_web_transport_connections_{active,high_water}`, `roc_web_transport_jobs_{active,high_water}`, `roc_web_transport_pull_jobs_active`, `roc_web_transport_streams_{active,high_water}`, `roc_web_transport_pull_queue_{depth,high_water}`, `roc_web_transport_revision_waiters_{active,high_water}`, `roc_web_transport_pull_queue_age_max_milliseconds`.
- **Lifecycle counters**: `roc_web_transport_{connections,handler_jobs,pull_jobs,streams}_admitted_total`, `roc_web_transport_streams_canceled_total`, `roc_web_transport_revision_{wakes,immediate_rewakes,heartbeats}_total`, `roc_web_transport_late_completions_total`.
- **Finite-enum drop reasons (11 fixed labels, zero dynamic cardinality)**: `roc_web_transport_drops_total{reason="..."}` for `max_connections`, `max_jobs`, `max_streams`, `shutting_down`, `header_timeout`, `body_timeout`, `idle_timeout`, `write_timeout`, `body_too_large`, `header_too_large`, and `producer_error`.
- **Histograms (cumulative OpenMetrics 1.0.0 buckets)**:
  - `roc_web_transport_pull_queue_age_milliseconds_{bucket,count,sum}` (`le` in `{0, 1, 5, 10, 25, 50, 100, 500, 1000, +Inf}`).
  - `roc_web_transport_request_duration_milliseconds_{bucket,count,sum}` (`le` in `{1, 5, 10, 25, 50, 100, 250, 500, 1000, 5000, +Inf}`).

### Terminal Observation Hook (`rf_config.observe`)

When `cfg->observe` is provided, the transport invokes it once per response upon termination:

```c
void observe(unsigned status, uint64_t representation_bytes, unsigned terminal_code);
```

| `terminal_code` | Internal Constant | Meaning |
| --- | --- | --- |
| `0` | `RF_TERMINAL_COMPLETE` | Full response representation written cleanly to the wire (`0` bytes for `HEAD`, `204`, `304`, and `1xx`). |
| `1` | `RF_TERMINAL_DISCONNECT` | Client disconnected, H2 stream received `RST_STREAM`, outbound TCP write or H2 flow-control window stalled past timeout, or shutdown aborted an incomplete response. |
| `2` | `RF_TERMINAL_ERROR` | Producer returned `RF_ERROR`, emitted bytes mismatched declared `producer->length`, or an internal response serialization/submission error occurred. |

---

## 3. Streaming Producers & Wake-on-Publication (`RF_WAIT_REVISION`)

`rf_producer` supports both fixed-length streaming (`length >= 0`, such as range/file responses) and unknown-length streaming (`length < 0`, such as compressed bodies and Server-Sent Events):

- **`HEAD` / `204` / `304` / `1xx`**: `pull()` is never called. For `HEAD` with `length >= 0`, the transport emits `Content-Length: <length>` and closes/frees the producer once headers finish writing.
- **HTTP/1.1 framing**: Fixed-length producers emit `Content-Length: <length>` and verify exact byte count on `RF_END`. Unknown-length producers emit `Transfer-Encoding: chunked` (or EOF-framed close on HTTP/1.0), flushing each `RF_DATA` chunk immediately and emitting `0\r\n\r\n` on `RF_END` (or closing abruptly without trailer on `RF_ERROR`).
- **HTTP/2 framing**: `h2_data_read_cb` returns `NGHTTP2_ERR_DEFERRED` whenever no pulled bytes are buffered, flushing headers/frames immediately without blocking sibling streams, and calls `nghttp2_session_resume_data` when `RF_DATA` or `RF_END` arrives.

### Lost-Wake-Free Revision Waiting

An SSE producer can return its last bytes and its next revision wait in one step. The event loop drains those bytes under ordinary flow control, then checks the publication epoch captured before the read. HTTP/2 streams completing together share one connection pump.

Parked event streams avoid polling and avoid holding worker threads:

1. Inside `pull()`, the producer snapshots `uint64_t snap = rf_wake_epoch()` **before** reading durable state (e.g., SQLite).
2. If no new revision is available, the producer sets `producer->wake_epoch = snap`, sets `*wait_ms` to its bounded heartbeat interval (default `30000 ms`, capped at `300000 ms`), and returns `RF_WAIT_REVISION`.
3. On the event loop thread, the transport registers the stream in an intrusive revision-waiter list (`rev_head`/`rev_tail`) and compares `rf_wake_epoch()` against `snap`:
   - If the epoch already advanced while the worker was reading/returning, the transport unlinks the waiter and immediately schedules a pull through the fair `pull_ready` queue (eliminating the snapshot/register lost-wake race).
   - Otherwise, the stream parks with a bounded heartbeat `uv_timer_t` and zero held workers.
4. After a durable write commits, the host calls `rf_notify_commit()`. It atomically increments the process-wide epoch and coalesces a single `uv_async_send(&server->wake_async)` per active server loop.
5. `on_commit_wake` walks **only** `rev_head` (leaving unrelated `RF_WAIT` timer streams completely untouched), cancels each woken waiter's heartbeat timer, and enqueues it onto the FIFO `pull_ready` queue.

---

## 4. Backpressure, Timeouts & Graceful Shutdown

### Negotiated Outbound Backpressure

- **HTTP/1.1**: Buffered responses stream in `64 KiB` chunks and producers pull in `16 KiB` chunks; the next chunk/pull is never started until `on_wire_write_done` confirms TCP absorbed the previous `uv_write`.
- **HTTP/2**: `nghttp2` enforces peer-negotiated stream and connection send windows (`SETTINGS_INITIAL_WINDOW_SIZE` and `WINDOW_UPDATE`). Because producer pulls are triggered only when `h2_data_read_cb` is invoked by `nghttp2` with an empty `pull_buf`, a stream whose remote window is `0` pauses pulling automatically (bounded to at most one `16 KiB` chunk in memory) while sibling streams continue flowing. If TCP itself backs up (`write_in_flight` and `wire_out >= 64 KiB`), inbound reads pause (`read_paused_backpressure`) and deferred pulls wait until `wire_out` drains below `32 KiB`.

### Inbound Incremental Upload Staging (`native/upload.h` / `ROC_WEB_STAGE_PATH`)

When `ROC_WEB_STAGE_PATH` and `ROC_WEB_STAGE_ROOT` are configured, `rf_serve` attaches `rf_upload_default_store()` and streams matching upload bodies (`POST`/`PUT`/`PATCH` on the exact configured path) incrementally to disk off the libuv event loop without buffering payloads in RAM:

- **Universal reserved-header stripping**: Any client header matching `rf_upload_is_reserved_header()` (`x-roc-web-upload-handle`, case-insensitive) is stripped on **all** HTTP/1.x and HTTP/2 requests (regular and staged, even when staging is disabled).
- **Handler handoff**: Staged requests pass an empty `req->body` (`len == 0`) and inject only the private request-scoped `x-roc-web-upload-handle` token. Out-of-band authorization, metadata inspection, and durable publication remain in Roc handlers; immediately after `rf_handler` returns on the worker thread (or off-loop on `503` dispatch failure), the transport calls `rf_upload_release(handle)` to revoke the token and unlink all unpublished temp files.
- **Off-loop credit & backpressure**: `rf_upload_writer_feed`, `rf_upload_writer_finish`, `rf_upload_writer_abort`, and `rf_upload_release` run strictly on the worker pool (`RF_JOB_STAGE`, bounded concurrent staging workers with a FIFO queue). HTTP/1.1 suspends socket reads (`read_paused_stage`) at `256 KiB` pending bytes and resumes below `128 KiB`. HTTP/2 enables `nghttp2_option_set_no_auto_window_update` and withholds per-stream `nghttp2_session_consume` receive credit until the worker writes bytes to disk (keeping sibling H2 streams unblocked while regular streams and DATA padding consume immediately).
- **Disconnect / abort cleanup**: Client disconnects, H2 `RST_STREAM`, and body timeouts detach and abort the staging writer off-loop (recovering H2 connection receive credit) so partial temp files are closed and unlinked. Regular non-staged routes remain completely unchanged.

### Timeouts

A single server-wide sweep timer enforces monotonic `uv_now` deadlines (overrideable via environment variables for testing or operator tuning):

| Timeout | Default | Env Override | Behaviour |
| --- | --- | --- | --- |
| Header / TLS handshake / preface | `15000 ms` | `RF_HEADER_TIMEOUT_MS` | `408 Request Timeout` on H1 header drip; close on TLS/preface stall; `RST_STREAM(CANCEL)` on incomplete H2 headers. |
| Request body idle | `30000 ms` | `RF_BODY_TIMEOUT_MS` | `408 Request Timeout` on stalled H1 body or stalled H2 request stream (leaving sibling H2 streams healthy). |
| Connection idle | `60000 ms` | `RF_IDLE_TIMEOUT_MS` | Silent close (with TLS `close_notify`) on idle H1 keep-alive; graceful `GOAWAY(NO_ERROR)` + close on idle H2. |
| Outbound write / H2 window stall | `30000 ms` | `RF_WRITE_TIMEOUT_MS` | Closes wedged slow TCP readers; resets wedged H2 streams (`RST_STREAM(CANCEL)`) or sends `GOAWAY(FLOW_CONTROL_ERROR)` if connection window is wedged at `0`. |

Active handler jobs and parked `RF_WAIT` / `RF_WAIT_REVISION` SSE streams are exempt from read and idle timeouts.

### Graceful Shutdown

On `SIGINT` or `SIGTERM` (`SIGBREAK` on Windows), the listener closes immediately, idle connections close immediately (`GOAWAY` on H2), and in-flight requests/streams drain up to `5000 ms` (`RF_SHUTDOWN_GRACE_MS`) before stragglers are forcibly closed, worker threads join, all `uv_close` callbacks finish, and `rf_serve` returns `0`.

---

## 5. Verification & Closed-Loop Local Capacity Receipts

### Functional, Simulation & Sanitizer E2E Suite

```bash
zig test native/scheduler.zig
python3 tests/transport_e2e.py
```

Builds `native/scheduler.zig` into a freestanding object (`-O ReleaseSafe -fPIC`) and links it with `native/upload.c` into ASan/UBSan, ThreadSanitizer, and `-O2` binaries compiled with `-std=c11 -Wall -Wextra -Werror -DNGHTTP2_NO_SSIZE_T` across 15 suites (C API & scheduler ABI self-test, IPv4/IPv6 port `0`, H1 binary echo/pipelining/chunked/100-continue/413, h2c prior knowledge, TLS ALPN `h2`/`http/1.1`/fallback/`configure_tls`, bounded `max_jobs`/`max_connections`, disconnect/`uv_close` RST stress, `SIGINT`/`SIGTERM` drain, TSan zero-race check including concurrent `/metrics` scrapes, macOS `leaks --atExit` zero-leak check, `rf_producer` + `rf_observer`, H2 flow-control backpressure & timeouts, `RF_WAIT_REVISION` wake-on-publication including lost-wake race, timer isolation, slow readers, and cancellation, the 1,000-seed Zig scheduler simulation + live `/metrics` OpenMetrics verification, and off-loop H1/H2 raw + multipart inbound upload staging including reserved-header spoofing strip, H1 read suspension, H2 manual receive-window credit, partial-file disconnect cleanup, and TSan concurrency).

### Loopback-Only Capacity Runner

`tests/capacity.py` launches the supplied local server binary itself strictly on `127.0.0.1` with private port `0` (`ROC_WEB_ADDRESS=127.0.0.1`, `ROC_WEB_PORT=0`) and declared budgets; it intentionally provides no external host or arbitrary target option.

```bash
# HTTP/1.1 idle keep-alive + H1 parked SSE + live commit-wake fan-out:
python3 tests/capacity.py .build/transport-e2e/test_server_opt \
  --keepalive 2000 --sse 2000 --sse-mode h1 --publish-path /publish

# HTTP/2 multiplexed 10k parked SSE + live 10k commit-wake fan-out:
python3 tests/capacity.py .build/transport-e2e/test_server_opt \
  --keepalive 0 --sse 10000 --sse-mode h2 --publish-path /publish

# Compiled Roc application binary (idle keep-alive):
python3 tests/capacity.py .build/hello-web --keepalive 2000 --sse 0
```

### Observed Local Receipts vs. Multi-Host Scaling Targets

**Local host environment:** `macOS 27.2.1` (`arm64`), 8 CPUs, 16 GiB RAM, `RLIMIT_NOFILE=1048575`, `kern.maxfilesperproc=61440`, `net.inet.ip.portrange=49152..65535` (16,384 ephemeral ports), `kern.ipc.somaxconn=128`. On single-host macOS loopback (`127.0.0.1`), client and server share one kernel TCP table (`net.inet.tcp.pcbcount`), where simultaneous distinct TCP loopback connections hit a macOS kernel ceiling around ~4,850–4,960 pairs (~10,000 total kernel TCP PCBs, reproduced independently with a plain Python `socket.listen/accept` loop).

#### Locally Observed Receipts (Measured on 127.0.0.1)

| Scenario | Binary | Declared Budget | Achieved | Peak RSS (Delta / Unit) | Server FDs (Base -> Peak -> Recovered) | Probe Latency Under Load (p50 / p95 / p99) | Commit-Wake Fan-Out | Exit |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| H1 idle keep-alive | `test_server_opt` | 2,000 conns | 2,000 / 2,000 | 6,176 KiB (1.86 KiB/conn) | 11 -> 2,011 -> 11 | 0.313 / 0.366 / 0.810 ms | — | 0 |
| H1 idle keep-alive | `.build/hello-web` (Roc) | 2,000 conns | 2,000 / 2,000 | 10,768 KiB (1.95 KiB/conn) | 11 -> 2,011 -> 11 | 0.357 / 1.045 / 1.153 ms | — | 0 |
| H1 parked SSE (`RF_WAIT_REVISION`) | `test_server_opt` | 2,000 streams | 2,000 / 2,000 | 8,016 KiB (2.78 KiB/stream) | 11 -> 2,011 -> 11 | 0.347 / 0.374 / 0.781 ms | 2,000 / 2,000 in 24.96 ms | 0 |
| H2 multiplexed parked SSE (`RF_WAIT_REVISION`) | `test_server_opt` | 10,000 streams (100 conns) | 10,000 / 10,000 | 20,992 KiB (1.85 KiB/stream) | 11 -> 111 -> 11 | 0.331 / 0.411 / 0.959 ms | 10,000 / 10,000 in 47.90 ms | 0 |

#### Scaling Targets (Unmeasured on Single-Host macOS Loopback)

The following tiers from `docs/parity.md` are **scaling targets**, **not** locally observed receipts on a single macOS loopback laptop:

- **10,000 distinct-TCP H1 connections**: Requires a Linux host or separate client load-generator host without macOS's ~10k shared loopback PCB ceiling.
- **100,000 idle keep-alive / parked SSE**: Target for a tuned Linux host (`fs.file-max`, `net.core.somaxconn`, multi-IP client generators, sized `ROC_WEB_CONNECTIONS` and `RF_MAX_STREAMS`). Extrapolating the locally measured ~1.9–2.8 KiB user-space footprint implies ~190–280 MiB server RSS before kernel socket buffers, to be confirmed by direct measurement on target hardware.
- **1,000,000 idle keep-alive / parked SSE**: Target for a suitably sized multi-IP Linux deployment with tuned kernel socket memory (`tcp_rmem`/`tcp_wmem`), file descriptor limits, and dedicated client generators; not yet observed.
