# Incremental Inbound Body Staging

Incremental inbound request body staging streams large `POST` / `PUT` / `PATCH` request bodies directly from the HTTP/1.1 or HTTP/2 wire into private temporary files on disk, rather than buffering entire request payloads in RAM or duplicating file bytes into JSON.

- Public C adapter API: [`native/upload.h`](../native/upload.h)
- Implementation: [`native/upload.c`](../native/upload.c)
- Roc modules: [`platform/Upload.roc`](../platform/Upload.roc), [`platform/Body.roc`](../platform/Body.roc)
- Tests: [`tests/upload_test.c`](../tests/upload_test.c), [`tests/upload_http_harness.c`](../tests/upload_http_harness.c), [`tests/upload_e2e.py`](../tests/upload_e2e.py), [`tests/staging.py`](../tests/staging.py), [`tests/basic_effects_e2e.py`](../tests/basic_effects_e2e.py)

## Design Overview

> **Important timing semantics (receive-before-dispatch):** On routes matching `ROC_WEB_STAGE_PATH`, the native HTTP/1.1 or HTTP/2 transport streams the inbound body from the network into private temporary files on disk **before** dispatching the request to the Roc handler. `Upload.PartReader` reuses those already-staged temporary files (and bounded form fields) to give handlers bounded, request-scoped, one-shot sequential chunk reads without loading entire payloads into RAM or JSON — it does **not** introduce a second network stack or keep the client socket half-open for application-driven wire reads during handler execution.

1. **Explicit operator opt-in:** Staging is disabled by default. It activates only when `ROC_WEB_STAGE_PATH` (an exact route path such as `/upload`) and `ROC_WEB_STAGE_ROOT` (a trusted local staging directory) are both configured.
2. **Transport owns wire framing; `upload.c` owns bounded body staging:** HTTP/1.1 (`llhttp`) and HTTP/2 (`nghttp2`) continue owning TCP/TLS I/O, framing, chunked decoding, and stream lifecycle, and push decoded body bytes incrementally into `rf_upload_writer_feed()`.
3. **Both `multipart/form-data` and ordinary raw bodies:**
   - `Content-Type: multipart/form-data; boundary=...` streams file parts (parts with a `filename` / `filename*` parameter) directly into private temp files using a bounded tail-window boundary matcher (`<= 74` bytes lookahead, zero-copy bulk writes on large chunks) while bounding text form fields in RAM.
   - Any other `Content-Type` (e.g. `application/octet-stream`, `image/png`, or omitted) streams directly to a single private raw staged part (`RF_UPLOAD_PART_RAW`).
4. **Same-directory private staging & atomic publish:**
   - All staged temp files live flat inside `staging_root` with cryptographically random names `.rf_stg_<32hex>.part` (`0600` mode, `O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC` on POSIX; `CREATE_NEW | FILE_ATTRIBUTE_TEMPORARY | FILE_FLAG_OPEN_REPARSE_POINT` with exclusive sharing on Windows).
   - Client filenames are sanitized only for advisory metadata (`safe_filename`) and are **never** used as temp paths or publish destinations.
   - Publishing a selected part uses `linkat`+`unlinkat` (`overwrite=false`) or `renameat` (`overwrite=true`) on POSIX (`MoveFileExW` on Windows). When `staging_root` and `dest_root` are on the same filesystem (recommended), publish is an O(1) atomic move. On cross-device `EXDEV` / `ERROR_NOT_SAME_DEVICE`, it stages a private `.rf_pub_<32hex>.tmp` inside the destination parent directory, verifies the SHA-256 digest while copying, syncs, atomically moves into place in that same directory, and unlinks the staged file.
5. **Request-scoped private one-shot handles:**
   - Completing a writer seals an `rf_upload_handle` with a 128-bit random hex token and immutable per-part metadata (name, sanitized filename, content type, byte count, SHA-256 digest, and bounded form field values — never file payload bytes and never temp file paths).
   - Each staged file/raw part is **one-shot**: once published or discarded, any second attempt returns `RF_UPLOAD_ERR_ALREADY_CONSUMED` (HTTP `409`).
   - Calling `rf_upload_release(handle)` at request end immediately invalidates the token and unlinks all remaining unpublished temporary files.
   - Client disconnect, stream reset, timeout, or limit violation calls `rf_upload_writer_abort(writer)` (and fatal errors in `feed()`/`finish()` immediately reclaim staged temp files too).

---

## Operator Configuration

Read via `rf_upload_config_from_env()` (and lazily initialized by `rf_upload_default_store()`):

| Environment Variable | Default | Description |
|---|---|---|
| `ROC_WEB_STAGE_PATH` | *(unset / disabled)* | Exact route path to stage (e.g. `/upload`). Must start with `/`; cannot contain `?`, `#`, `\`, control chars, or `.`/`..` segments. Matches exact path before `?query` on `POST`, `PUT`, and `PATCH` only (`GET`/`HEAD`/`DELETE` bypass staging). |
| `ROC_WEB_STAGE_ROOT` | *(required when path set)* | Trusted local directory where private `.rf_stg_*.part` files are created. Created with mode `0700` if absent; rejected if it is a symlink / reparse point. Setting `ROC_WEB_STAGE_PATH` without `ROC_WEB_STAGE_ROOT` fails closed. |
| `ROC_WEB_STAGE_MAX_BODY_BYTES` | `67108864` (64 MiB) | Maximum total inbound request body bytes (including multipart framing). |
| `ROC_WEB_STAGE_MAX_PART_BYTES` | `33554432` (32 MiB) | Maximum bytes for any single staged file or raw part. |
| `ROC_WEB_STAGE_MAX_DISK_BYTES` | `268435456` (256 MiB) | Aggregate byte cap across **all** concurrent active writers and unreleased handles in the store. Enforced atomically before writing each chunk. |
| `ROC_WEB_STAGE_MAX_PARTS` | `16` | Maximum file (or raw) parts per request. |
| `ROC_WEB_STAGE_MAX_FIELDS` | `64` | Maximum non-file multipart form fields per request. |
| `ROC_WEB_STAGE_MAX_FIELD_BYTES` | `65536` (64 KiB) | Maximum in-RAM bytes per form field. |
| `ROC_WEB_STAGE_MAX_TOTAL_FIELD_BYTES` | `1048576` (1 MiB) | Maximum total in-RAM bytes across all form fields in one request. |
| `ROC_WEB_STAGE_MAX_HEADER_BYTES` | `16384` (16 KiB) | Maximum bytes for multipart preamble, epilogue, or a single part's headers. |
| `ROC_WEB_STAGE_MAX_SESSIONS` | `32` | Maximum concurrent active staging writers plus unreleased request handles. |
| `ROC_WEB_STAGE_FSYNC_STAGE` | `false` | `fsync` / `FlushFileBuffers` staged temp files on part close. |
| `ROC_WEB_STAGE_FSYNC_PUBLISH` | `true` | `fsync` / `FlushFileBuffers` published files (and destination parent dir on POSIX) during publish. |

---

## Transport Hookup Guide (H1 / H2 / Host)

The adapter API in [`native/upload.h`](../native/upload.h) does not require any changes to [`native/rf.h`](../native/rf.h).

### 1. Strip Reserved Header from Untrusted Clients

In both `transport_h1.c` and `transport_h2.c`, drop any client-supplied header where `rf_upload_is_reserved_header(name)` returns `true` (`x-roc-web-upload-handle`, case-insensitive) so clients cannot spoof a staged body handle.

### 2. Begin Staging After Request Headers Complete

- **HTTP/1.1 (`h1_on_headers_complete`)** and **HTTP/2 (`NGHTTP2_HEADERS` frame complete):**
  1. Fetch `rf_upload_store *store = rf_upload_default_store();` (returns `NULL` when staging is disabled).
  2. Check `rf_upload_should_stage(store, method_slice, target_slice)`.
  3. If `true`:
     - Bypass the small in-memory `server->max_body_bytes` check for this request (limits are enforced by `store` up to `rf_upload_max_body_bytes(store)`).
     - Call:
       ```c
       rf_upload_status st = rf_upload_writer_begin(
           store, content_type_slice, has_content_length ? (int64_t)content_length : -1,
           &writer, err, sizeof(err));
       ```
     - If `st != RF_UPLOAD_OK`, respond immediately with `rf_upload_http_status(st)` (e.g. `400`, `413`, `503`) before sending `100 Continue` or reading body bytes.

### 3. Stream Inbound Chunks

- **HTTP/1.1 (`h1_on_body`)** and **HTTP/2 (`h2_on_data_chunk_recv_cb`):**
  - If a writer is active on this connection/stream, call:
    ```c
    rf_upload_status st = rf_upload_writer_feed(writer, data, len, err, sizeof(err));
    ```
  - If `st != RF_UPLOAD_OK`, call `rf_upload_writer_abort(writer); writer = NULL;` and respond with `rf_upload_http_status(st)` (`400`, `413`, `507`, `500`).

### 4. Cleanup on Disconnect / Reset / Timeout

- In `rf_h1_reset_request`, `rf_h1_cleanup`, and `rf_h2_stream_destroy`:
  ```c
  rf_upload_writer_abort(writer);
  writer = NULL;
  ```
  `rf_upload_writer_abort(NULL)` is a safe no-op.

### 5. Finish Staging and Dispatch to Normal Handler

- **HTTP/1.1 (`h1_on_message_complete`)** and **HTTP/2 (`END_STREAM`):**
  ```c
  rf_upload_handle *handle = NULL;
  rf_upload_status st = rf_upload_writer_finish(writer, &handle, err, sizeof(err));
  writer = NULL; /* always consumed by finish, even on failure */
  ```
  - On failure, send `rf_upload_http_status(st)` (all temp files are already unlinked).
  - On success:
    - Attach `handle` to `rf_job` so `rf_job_destroy()` unconditionally calls `rf_upload_release(job->upload_handle)`.
    - Inject the private header `RF_UPLOAD_HANDLE_HEADER: <rf_upload_handle_token(handle)>` onto the `rf_request` header list and/or place the compact JSON from `rf_upload_handle_metadata_json(handle)` into `request.body`. File payload bytes never enter `request.body` or JSON.
    - If `rf_job_create` or `rf_job_pool_submit` fails, call `rf_upload_release(handle)` immediately.

### 6. Host Effect Routing (`upload.*`)

In `native/host.zig` (or `native/effects.c`), route operations prefixed with `"upload."` to:
```c
rf_upload_effect(NULL /* uses rf_upload_default_store() */, operation, json)
```
which returns the same malloc-owned `{"ok": ...}` / `{"error": "<code>: <detail>"}` JSON envelope as `rf_effect()`.

### 7. Optional Startup Orphan Sweep

On server startup (before accepting requests), optionally call:
```c
rf_upload_sweep_stale(store, 0 /* or age_ms */, 1024);
```
to remove `.rf_stg_<32hex>.part` orphan files left behind if a previous server process terminated via `SIGKILL` or power loss.

---

## Metadata JSON & Effect Operations

### Compact Metadata Object

Returned by `rf_upload_handle_metadata_json(handle)` and `upload.inspect`:

```json
{
  "handle": "7c9f4e2a81b3d0e6a4f1c2b8901234ef",
  "mode": "multipart",
  "total_bytes": 16777812,
  "staged_disk_bytes": 16777216,
  "parts": [
    {
      "index": 0,
      "kind": "field",
      "name": "album",
      "filename": "",
      "content_type": "text/plain",
      "bytes": 11,
      "sha256": "...",
      "consumed": false,
      "value": "summer-2026"
    },
    {
      "index": 1,
      "kind": "file",
      "name": "primary",
      "filename": "movie.bin",
      "content_type": "application/octet-stream",
      "bytes": 12582912,
      "sha256": "...",
      "consumed": false
    }
  ]
}
```

Notes:
- Non-UTF-8 form fields emit `"utf8": false` and `"value_base64": "..."` instead of `"value"`.
- File (`"file"`) and raw (`"raw"`) parts **never** include payload data or private staging file paths in metadata JSON.

### `rf_upload_effect()` Operations

| Operation | Input JSON | Success `{"ok": ...}` |
|---|---|---|
| `upload.inspect` | `{"handle": "<32-hex>"}` | Metadata object above |
| `upload.publish` | `{"handle": "<32-hex>", "part": 0, "root": "/trusted/dir", "path": "sub/file.bin", "expected_sha256": null, "overwrite": false, "create_dirs": true}` | `{"part": 0, "bytes": 1234, "sha256": "...", "path": "sub/file.bin"}` |
| `upload.discard` | `{"handle": "<32-hex>", "part": 1}` | `{"discarded": true, "part": 1}` |
| `upload.open_reader` | `{"handle": "<32-hex>", "part": 0}` | `{"part": 0, "bytes": 123456}` (claims the part exclusively for one-shot sequential reads; mutually exclusive with `upload.publish`, `upload.discard`, and any second `upload.open_reader`) |
| `upload.read_chunk` | `{"handle": "<32-hex>", "part": 0, "max_chunk_bytes": 65536, "max_total_bytes": 1048576}` | `{"part": 0, "bytes": 65536, "offset": 65536, "eof": false, "chunk_base64": "..."}` (repeatable `eof: true` with `bytes: 0` after EOF; `max_total_bytes` is monotonically narrowed and can never widen) |
| `upload.release` | `{"handle": "<32-hex>"}` | `{"released": true}` (revokes token & unlinks all remaining non-busy temp files early; transport's `rf_upload_release(handle)` still frees the struct cleanly at request end) |
| `upload.stats` | `{}` | `{"active_writers": 0, "active_handles": 0, "active_sessions": 0, "staged_files": 0, "staged_disk_bytes": 0, "total_completed": ..., "total_aborted": ..., "total_published": ..., "total_discarded": ...}` |

---

## Request-Scoped One-Shot Chunk Reads (`Upload.PartReader`) & Ordinary Buffered Bodies (`Body`)

### Staged Parts (`Upload.PartReader`)

When a handler wants to inspect, hash, parse, or transform a staged raw body or multipart part incrementally instead of publishing it directly to disk, use `Upload.open_reader!`:

- **One-shot exclusive claim:** `Upload.open_reader!(req, part_index)` claims the part exclusively. A second `open_reader!`, `publish!`, or `discard!` on the same part returns `AlreadyConsumed` (`409`).
- **Narrow-only bounds:** `Upload.PartReader.with_limit(reader, max_total)` and `Upload.PartReader.with_chunk_bytes(reader, chunk_sz)` only ever narrow limits (capped at `1..1_048_576` bytes per chunk) and are enforced both in Roc and monotonically in native `rf_upload_reader_read()`. Exceeding the total cap returns `Err(TooLarge({ limit_bytes, received_at_least }))`.
- **Mixed partial + remainder reads & repeatable `End`:** Callers may read one or more leading chunks with `PartReader.read!`, then drain the remaining bytes with `PartReader.read_all!` or `PartReader.fold_chunks!`. Once EOF is reached, `PartReader.read!` stably returns `Ok(End)` on every subsequent call.
- **Request-scoped lifetime:** The underlying native file descriptor and handle token expire automatically when the request handler returns (`rf_upload_release(handle)`), closing any open reader FD and unlinking the staged temporary file.

```roc
reader0 = Upload.open_reader!(req, 0)?
reader = reader0
	.with_chunk_bytes(32768)
	.with_limit(2 * 1024 * 1024)

# Read a leading header chunk, then drain the remainder:
match Upload.PartReader.read!(reader) {
	Ok(Chunk(header_chunk)) => {
		rest = Upload.PartReader.read_all!(reader)?
		# Repeated read! after EOF stably returns Ok(End).
		...
	}
	Ok(End) => ...
	Err(TooLarge({ limit_bytes, received_at_least })) => ...
}
```

### Ordinary Non-Staged Buffered Bodies (`platform/Body.roc` & `Upload.buffered_*`)

For ordinary routes where `Web.Request.body` is already buffered in memory (within `Settings.body_bytes`), `platform/Body.roc` (also re-exported through `Upload.buffered_*` helpers) provides the matching pure explicit-cursor API:

- `Upload.buffered_from_request(req)` / `Body.from_request(req)`
- Narrow-only `buffered_with_limit` / `buffered_with_chunk_bytes`
- Explicit-cursor `buffered_read` (`Ok(Chunk(bytes, next_body))` / `Ok(End(done_body))`, repeatable `End`), `buffered_read_all` (mixed remainder after partial `buffered_read`), and `buffered_fold_chunks!`
- Exact `Err(TooLarge({ limit_bytes, received_at_least }))` error parity with `Upload.PartReader`.

---

## Status Codes & HTTP Status Mapping

| `rf_upload_status` | `rf_upload_status_code` | `rf_upload_http_status` | Meaning |
|---|---|---|---|
| `RF_UPLOAD_OK` | `ok` | `200` | Operation succeeded |
| `RF_UPLOAD_ERR_INVALID` | `invalid_argument` | `400` | Invalid API argument, disabled store, or publishing a form field as a file |
| `RF_UPLOAD_ERR_BAD_REQUEST` | `bad_request` | `400` | Malformed `Content-Type` / multipart framing, missing boundary, truncated body, `Content-Length` mismatch |
| `RF_UPLOAD_ERR_TOO_LARGE` | `payload_too_large` | `413` | Exceeded `max_body_bytes`, `max_part_bytes`, `max_parts`, `max_fields`, `max_field_bytes`, `max_total_field_bytes`, or `max_header_bytes` |
| `RF_UPLOAD_ERR_DISK_QUOTA` | `disk_quota_exceeded` | `507` | Exceeded aggregate `max_aggregate_disk_bytes` across active sessions or filesystem `ENOSPC`/`ERROR_DISK_FULL` |
| `RF_UPLOAD_ERR_LIMIT` | `session_limit_exceeded` | `503` | Exceeded `max_active_sessions` concurrent uploads |
| `RF_UPLOAD_ERR_NOT_FOUND` | `not_found` | `404` | Unknown, revoked, or released handle token; out-of-range part index; missing parent dir when `create_dirs=false` |
| `RF_UPLOAD_ERR_ALREADY_CONSUMED` | `already_consumed` | `409` | One-shot part was already published, discarded, or is currently in-flight |
| `RF_UPLOAD_ERR_ALREADY_EXISTS` | `already_exists` | `409` | Destination exists and `overwrite=false` |
| `RF_UPLOAD_ERR_PATH_ESCAPE` | `path_escape` | `403` | Path traversal (`..`), absolute/backslash/colon path, Windows reserved name, or symlink/reparse point in `dest_root`, parent dirs, or destination leaf |
| `RF_UPLOAD_ERR_SHA_MISMATCH` | `sha256_mismatch` | `409` | `expected_sha256` did not match the staged part's computed SHA-256 |
| `RF_UPLOAD_ERR_IO` | `io_error` | `500` | Unexpected OS filesystem error |
| `RF_UPLOAD_ERR_OOM` | `out_of_memory` | `500` | Memory allocation failure |

---

## Platform Notes & Candid Limits

- **Crash orphans (`SIGKILL` / power loss):** Graceful disconnects, handler failures, and error exits clean up staged files immediately. If the process is terminated abruptly (`SIGKILL`, kernel panic, power loss), orphaned `.rf_stg_<32hex>.part` files remain in `staging_root` until `rf_upload_sweep_stale()` runs on next startup.
- **Same-filesystem staging recommended:** Keeping `ROC_WEB_STAGE_ROOT` on the same volume/filesystem as `dest_root` makes publish an O(1) atomic move with zero extra disk writes. Cross-device publishing (`EXDEV` / `ERROR_NOT_SAME_DEVICE`) works automatically via a same-directory temp copy + SHA-256 verification + atomic rename, at the cost of temporary 2x disk space during the copy.
- **Published file mode (POSIX):** Staged files are created `0600` (owner read/write only) and retain `0600` when moved into `dest_root`, keeping published files private to the service user by default.
- **`multipart/form-data` framing rules:** Requires RFC 7578 `\r\n` (CRLF) boundary and header delimiters and rejects deprecated `Content-Transfer-Encoding` values other than `binary` / `8bit` / `7bit` (returning `400`).
- **Windows x64 portability & verification:** `native/upload.c` has a complete native Win32/BCrypt implementation (`SRWLOCK`, `INIT_ONCE`, `BCryptGenRandom`, `CreateFileW` with exclusive sharing + `FILE_FLAG_OPEN_REPARSE_POINT`, `MoveFileExW`, reparse-point checks, and Windows reserved-name rejection) with zero POSIX-only headers under `_WIN32`. On this macOS arm64 development host, Windows x64 compilation and header hygiene are validated via `zig cc -target x86_64-windows-gnu -std=c11 -Wall -Wextra -Werror -Wpedantic`; live Windows runtime execution should be validated on the native Windows x64 CI lane.
