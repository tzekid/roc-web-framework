# Protocol Conformance, Generation Retention, and Operator Inspection

This document specifies the end-to-end conformance suites covering:

1. **Checked Roc application generation retention and operator inspection** across live in-process hot reloads (`tests/fixtures/generation/**`, `tests/generation_stream.py`).
2. **Valid, ordinary HTTP/1.1 differential conformance and H1-vs-H2 decoded equivalence** against Go's standard library `net/http` server and independent `net/http` client (`tests/differential.py`).

## Scope & Non-Goals

- **In scope**: Strictly valid, ordinary RFC 9110 / RFC 9112 / RFC 9113 HTTP/1.1 and HTTP/2 exchanges (keep-alive, chunked transfer encoding, request trailers, `Expect: 100-continue`, binary payloads, arbitrary TCP segmentation, byte-by-byte framing, pipelining, `h2c` prior knowledge, TLS ALPN `http/1.1` and `h2`, negotiated gzip decoding), plus live compiled Roc generation reference counting, dynamic library retention, exact-once retired `shutdown!` execution, and dev-vs-prod operator inspection boundaries.
- **Explicit non-goals**: Vulnerability research, malformed-traffic reproduction, request-smuggling/desync payloads, or exploit fuzzing. Every generated wire sequence is a well-formed RFC-compliant HTTP request stream.

## Owned Conformance Files

| File | Role |
| --- | --- |
| `tests/fixtures/generation/main.roc` | Checked Roc 0.1.0 application fixture with typed `Routes`, typed `Panel` view, unique per-generation `Context` (`Security.token!`), generation-specific code formula (`step_formula`), gated `Sse.unfold!` event source (`Effects.fs_stat!` / `Effects.fs_read_text!`), and `GEN_INIT` / `GEN_SHUTDOWN` lifecycle logs. |
| `tests/fixtures/generation/routes.json` | Composable route spec (`GET /`, `GET /info`, `GET /stream/{id:Str}`) generating `generated/Routes.roc` and `generated/routes.json`. |
| `tests/fixtures/generation/views/Panel.html` | Checked template generating `generated/Panel.roc` and `generated/views.json`. |
| `tests/generation_stream.py` | End-to-end conformance runner proving generation retention (static Gen 0 -> dynamic Gen 1 -> dynamic Gen 2) across live SSE streams, build-failure preservation, exact-once `shutdown!` retirement, and dev/prod operator inspection boundaries. |
| `tests/differential.py` | Seeded differential HTTP/1.1 wire harness (owned compiled Roc binary vs. standard Go `net/http` simple binary echo) plus independent Go `net/http` client H1-vs-H2 decoded equivalence across plaintext HTTP/1.1, `h2c`, TLS ALPN `http/1.1`, and TLS ALPN `h2`. |
| `docs/protocol-conformance.md` | This conformance specification and observed local verification receipts. |

---

## 1. Generation Retention & Operator Inspection

### Source-Verified Runtime Contract

Source reading of `native/generation.c`, `native/host.zig`, `native/resources.c`, `native/inspect.c`, `native/inspector.html`, `tools/hot.py`, `tools/view_hot.py`, and `tools/project.py` establishes the exact lifecycle invariants verified by `tests/generation_stream.py`:

1. **Reference-counted generation pinning (`native/generation.c`, `native/host.zig`)**:
   - `rf_generation_start()` initializes generation 0 from the statically linked application archive (`dynamic = 0`, `refs = 1`) and invokes `init!()`.
   - Each request calls `rf_generation_acquire()`, which polls `ROC_WEB_DEV_MANIFEST` (under `RF_DEV_HOST` only) and increments `current->refs`.
   - When `tools/hot.py` rebuilds a Roc change, it compiles a fresh shared module (`app-<rev>.dylib` / `.so` / `.dll`) and atomically replaces the 3-line manifest (`<abi>\n<path>\n<revision>\n`).
   - On the next request, `poll_generation()` validates `RF_DEV_ABI`, calls `uv_dlopen()`, resolves all 9 platform ABI exports (`rf_roc_init`, `rf_roc_respond`, `rf_roc_shutdown`, `rf_roc_advance`, `rf_roc_drop_source`, `rf_roc_transform`, `rf_roc_drop_transform`, `rf_roc_run_job`, `rf_roc_drop_job`), invokes the new generation's `init!()`, swaps `current`, updates view generation (`view.set_generation`), stops the retired generation's background jobs, and calls `rf_generation_unref(old)`.
   - When a handler returns `Web.stream(source)`, `EventStream.create()` in `native/host.zig` calls `rf_generation_ref(active)` and records `owner = active`. Every `EventStream.advance()` executes `rf_generation_state(self.owner).api.advance(...)` on that pinned generation's function table and retained affine source state.
   - Because `old->refs` remains `> 0` while any old request or stream is open, `rf_generation_unref(old)` during the swap does **not** run `rf_destroy_app(old->state)` (`shutdown!`) and does **not** call `uv_dlclose(&old->library)`.
   - Only when the final pinned stream finishes (or closes) and `EventStream.close()` drops `old->refs` to `0` does `rf_generation_unref()` invoke `shutdown!(old_context)` (strictly once) and `uv_dlclose()` (for dynamic generations).

2. **Development inspector & production boundary (`native/resources.c`, `native/inspect.c`, `native/inspector.html`, `tools/hot.py`)**:
   - Under `RF_DEV_HOST` (`./web dev`), `rf_public_request()` serves four loopback-bound operator inspection endpoints with `Cache-Control: no-store`, accepting only `GET` and `HEAD` (`405 Method Not Allowed` with `Allow: GET, HEAD` for other methods):
     - `GET /_dev`: embedded HTML application inspector (`native/inspector.html`) linking to `/_dev/status`, `/_dev/data`, and `/_dev/metrics`.
     - `GET /_dev/status`: JSON status atomically written by `tools/hot.py` (`generation`, `error`, and generated `catalogs` from `generated/*.json` including `routes` and `views`). On a failed build, `tools/hot.py` keeps `serving_revision` unchanged, leaves the manifest untouched, and surfaces the compiler error in `error`.
     - `GET /_dev/data`: read-only SQLite schema inspection (`SQLITE_OPEN_READONLY` in `native/inspect.c`) exposing user table names, column names/types, and primary-key flags while excluding internal tables and **never** exposing row data.
     - `GET /_dev/metrics`: finite-label OpenMetrics 1.0.0 exposition (`application/openmetrics-text; version=1.0.0; charset=utf-8`) terminated by `# EOF\n`, including `roc_web_responses_total`, `roc_web_terminations_total`, `roc_web_transport_streams_active`, and `roc_web_transport_connections_active`.
   - In production builds (`./web build`, compiled without `RF_DEV_HOST`), `/_dev`, `/_dev/status`, `/_dev/data`, and `/_dev/metrics` are compiled out and fall through to the application handler (`404` in the fixture) even if `ROC_WEB_DEV_MANIFEST` or `ROC_WEB_DEV_INFO` is set in the environment. Explicit `ROC_WEB_METRICS` remains available when configured.

### What `tests/generation_stream.py` Proves End-to-End

1. **Checked fixture compilation**: runs `./web check tests/fixtures/generation/main.roc` (view codegen, route codegen, and `roc check`).
2. **Gen 0 baseline & full dev inspector verification**: validates `/info`, `/`, `/_dev`, `/_dev/status` (`generation == 0`, `error == null`, `routes` + `views` catalogs), `/_dev/data` (`items` table schema without leaking `PRIVATE_ROW_SECRET_999`), `/_dev/metrics` (`roc_web_transport_streams_active == 0`), `HEAD`, `405` on `POST`, and `Cache-Control: no-store`.
3. **Static Gen 0 -> Dynamic Gen 1 retention across live SSE**:
   - Opens `S0` (`/stream/s0`) on Gen 0; verifies `phase=0` (`gen=gen0`, `token=tok0`, `calc=g0-code:1`) and `roc_web_transport_streams_active == 1`.
   - Hot-swaps `main.roc` to Gen 1 (`gen1`, `beta-v1`, `g1-code:${step*100+2}`) without restarting the listener (`LISTEN` count remains `1`).
   - Verifies ordinary requests (`/info`, `/`) and new stream `S1` (`/stream/s1`) immediately observe Gen 1 (`tok1 != tok0`, `calc=g1-code:2`), while `roc_web_transport_streams_active == 2`.
   - Asserts `GEN_SHUTDOWN gen=gen0` count remains **0** while `S0` is open.
   - Releases `S0` via a file gate outside the watched app directory (`GEN_GATE_DIR/s0.release`); asserts `S0` emits `phase=1` and `phase=2` using Gen 0's own code (`g0-code:11`, `g0-code:21`) and retained state (`tok0`, `nonce0`, `polls >= 1`), finishes cleanly at chunked EOF, and only then triggers `GEN_SHUTDOWN gen=gen0 token=<tok0>` **strictly once**.
4. **Build-failure preservation & Dynamic Gen 1 -> Dynamic Gen 2 library retention**:
   - While `S1` pins dynamically loaded `app-1.dylib` / `.so`, writes a broken `main.roc`; verifies `/_dev/status` reports `generation == 1` with non-empty `error`, `/info` continues serving Gen 1, and `S1` stays alive.
   - Hot-swaps to valid Gen 2 (`gen2`, `gamma-v2`, `g2-code:${step*1000+3}`); verifies `/info`, `/_dev/status` (`error == null`), and new stream `S2` observe Gen 2 while dynamic Gen 1 is neither `uv_dlclose`d nor shut down (`GEN_SHUTDOWN gen=gen1` remains **0**).
   - Releases `S1`; verifies `S1` finishes cleanly on dynamic Gen 1's own code (`g1-code:102`, `g1-code:202`) and state (`tok1`, `nonce1`), and only then triggers `GEN_SHUTDOWN gen=gen1 token=<tok1>` **strictly once**.
   - Releases `S2`, verifies clean completion and `GEN_SHUTDOWN gen=gen2 == 0` while Gen 2 remains current, then sends `SIGTERM` and asserts exit code `0` with total counts `GEN_INIT == (1, 1, 1)` and `GEN_SHUTDOWN == (1, 1, 1)`.
5. **Production boundary (`./web build`)**: builds the same fixture without `RF_DEV_HOST`, asserts `/_dev`, `/_dev/status`, `/_dev/data`, and `/_dev/metrics` all return `404` even with dev env vars set, asserts `ROC_WEB_METRICS=/metrics` returns `200` OpenMetrics, verifies SSE completion, and asserts exact-once `GEN_SHUTDOWN` on clean `SIGTERM`.

---

## 2. Differential HTTP/1.1 & H1-vs-H2 Protocol Conformance

### Source-Verified Transport Properties

- **Plaintext protocol multiplexing (`native/transport.c`)**: `RF_PROTO_DETECT` incrementally matches the 24-byte HTTP/2 client preface (`PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n`); exact matches enter `nghttp2` (`h2c`), while any diverging byte replays buffered bytes into `llhttp` HTTP/1.x.
- **HTTP/1.1 framing & pipelining (`native/transport_h1.c`)**: binary bodies, `Content-Length`, `Transfer-Encoding: chunked` with RFC 9112 trailers, `Expect: 100-continue`, `HEAD` zero-body handling, persistent keep-alive, and pipelining (`HPE_PAUSED` with `leftover` tail buffering up to `RF_MAX_HEADER_BYTES = 64 KiB` while an active request executes).
- **HTTP/2 framing & trailers (`native/transport_h2.c`)**: `h2c` prior knowledge and TLS ALPN `h2`, concurrent multiplexed streams, binary `DATA` frames, and trailing `HEADERS` frames with `END_STREAM` (`NGHTTP2_HCAT_HEADERS`).
- **Negotiated compression (`native/compression.c`)**: `rf_prepare_response` negotiates `gzip`/`br`/`zstd` for bodies `>= 1024` bytes when offered in `Accept-Encoding` and leaves `Accept-Encoding: identity` uncompressed.

### What `tests/differential.py` Proves

`tests/differential.py` builds the owned compiled Roc binary (`examples/hello/main.roc`: `GET /` -> `200 "Hello from Roc!"`, `POST /echo` -> `200 application/octet-stream` binary echo, default -> `404 "Not found"`) and an independent self-contained Go standard library `net/http` binary providing both the reference server (plaintext H1+h2c and TLS H1+h2) and an independent H1/H2 client:

1. **Part A — Wire-level HTTP/1.1 differential testing (Framework vs. Go `net/http`)**:
   - Deterministic seeded generator (`--seed`, `--cases`) producing 5 curated scenarios plus `N` randomized valid ordinary sequences on persistent keep-alive connections ending in `Connection: close` with clean EOF assertions:
     - **`byte_by_byte`**: `1 byte` per `socket.sendall()` (`TCP_NODELAY`) across keep-alive `GET /`, binary `Content-Length`, multi-chunk `Transfer-Encoding: chunked` with valid `Trailer:` + trailer fields, `HEAD /missing`, and follow-up `GET /`.
     - **`pipelined_burst` & `pipelined_segmented`**: up to 7 mixed valid requests in one flight (including `POST /echo` CL binary, multi-chunk binary + trailers, empty chunked + trailer, `GET /`, `HEAD /not-found`, query-string `404`), delivered both in a single write and cut across randomized TCP segment boundaries.
     - **`segmented` & `whole`**: arbitrary TCP write splits across headers, CRLFs, chunk hex sizes (lowercase and uppercase), binary bodies (`0x00..0xFF`, NULs, CRLF/HTTP-marker sequences, empty to `64 KiB`), trailers, and `Expect: 100-continue` (both `Content-Length` and chunked+trailers).
   - Sends the **exact same wire byte schedule** to both the compiled Roc framework and Go `net/http`, decodes all responses with an independent RFC 9112 parser, and asserts strict equality of `(status, content_type, exact body bytes, 100-continue, clean EOF)` for every request.

2. **Part B — Independent client H1 vs. H2 decoded equivalence (10 protocol runs)**:
   - Runs a 24-request deterministic corpus (including `GET /`, `GET /missing?alpha=1&beta=two`, `HEAD /missing`, `PUT /echo`, empty/1B/256B/marker/32 KiB/64 KiB binary `POST /echo`, HTTP/1.1 chunked trailers and HTTP/2 trailing `HEADERS` trailers, multi-valued headers, and `Accept-Encoding: gzip` on a compressible binary body) via the independent Go `net/http` client across:
     - Compiled framework: `h1`, `h2c` (sequential), `h2c` (concurrent multiplexed), `tls_h1` (ALPN `http/1.1`), `tls_h2` (sequential ALPN `h2`), `tls_h2` (concurrent multiplexed ALPN `h2`).
     - Go `net/http` reference: `h1`, `h2c` (concurrent multiplexed), `tls_h1`, `tls_h2` (concurrent multiplexed).
   - Asserts exact negotiated wire protocol (`HTTP/1.1` vs. `HTTP/2.0`), exact decoded `(status, content_type, body_len, body_sha256)` parity across all 10 runs, and verifies `Content-Encoding: gzip` was actually negotiated and decoded identically on all 6 framework protocol modes.

---

## 3. Running the Conformance Suites

```bash
# Checked fixture validation
python3 web check tests/fixtures/generation/main.roc

# Generation retention + dev/prod operator inspection (locked vendor libs or --system-libs)
python3 tests/generation_stream.py
python3 tests/generation_stream.py --system-libs

# Differential HTTP/1.1 (vs Go net/http) + independent H1-vs-H2 equivalence
python3 tests/differential.py
python3 tests/differential.py --seed 20261202 --cases 40
```

Both runners prepend `/opt/homebrew/bin` on Apple Silicon macOS when present so native `arm64` CMake and `pkg-config` match the `arm64` Roc and Zig toolchains.

---

## 4. Observed Local Verification Receipts

**Host & toolchain:** `macOS 27.2.1` (`arm64`, Build `26B131`), `Roc 0.1.0`, `Zig 0.17.1`, `Go 1.27.4` (`darwin/arm64`), `Python 3.15.2`.

| Command | Result | Observed Evidence |
| --- | --- | --- |
| `python3 web check tests/fixtures/generation/main.roc` | Pass (exit `0`) | `views build ok: 1 template(s)`, `routes build ok: 3 route(s)`, `No errors found` for `tests/fixtures/generation/main.roc`. |
| `python3 tests/generation_stream.py` (locked static vendor deps) | Pass (exit `0`) | `dev_generations: ["gen0", "gen1", "gen2"]`, `reloads: [1, 3]` (failed build preserved Gen 1 in `/_dev/status`), `s0_polls: 188`, `s1_polls: 323`, `shutdowns: 3` (each retired/final generation shut down strictly once), `prod_dev_routes_404: 4`, `prod_stream_events: 3`, `prod_shutdowns: 1`. |
| `python3 tests/generation_stream.py --system-libs` | Pass (exit `0`) | `dev_generations: ["gen0", "gen1", "gen2"]`, `reloads: [1, 3]`, `s0_polls: 205`, `s1_polls: 694`, `shutdowns: 3`, `prod_dev_routes_404: 4`, `prod_stream_events: 3`, `prod_shutdowns: 1`. |
| `python3 tests/differential.py` (`seed=20261201`, `--cases 25`) | Pass (exit `0`) | `30` wire H1 sequences (`114` requests across `byte_by_byte: 6`, `pipelined_burst: 6`, `pipelined_segmented: 6`, `segmented: 7`, `whole: 5`) matched Go `net/http` byte-for-byte; `24`-request corpus matched across `10` independent H1/h2c/TLS-H1/TLS-H2 runs with gzip verified across all `6` framework modes; all 4 servers exited `0`. |
| `python3 tests/differential.py --seed 20261202 --cases 40` | Pass (exit `0`) | `45` wire H1 sequences (`158` requests across `byte_by_byte: 9`, `pipelined_burst: 9`, `pipelined_segmented: 9`, `segmented: 10`, `whole: 8`) matched Go `net/http` byte-for-byte; `24`-request corpus matched across `10` independent H1/h2c/TLS-H1/TLS-H2 runs with gzip verified across all `6` framework modes; all 4 servers exited `0`. |
