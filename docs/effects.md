# Bounded Platform Effects (`native/effects.c` & `platform/Effects.roc`)

This document specifies the bounded platform effects library for the Roc web framework.

## Architecture & Interface

- **C header:** [`native/effects.h`](../native/effects.h)
- **C implementation:** [`native/effects.c`](../native/effects.c)
- **Public Roc module:** [`platform/Effects.roc`](../platform/Effects.roc)
- **Tests:** [`tests/effects_native_test.c`](../tests/effects_native_test.c), [`tests/effects_roc_e2e.roc`](../tests/effects_roc_e2e.roc), [`tests/effects_e2e.py`](../tests/effects_e2e.py)

### C ABI

```c
char *rf_effect(const char *operation, const char *json);
```

- All non-database host calls from `Host.perform! : Str, Str => Str` route to `rf_effect(operation, json)` (`db.*` routes to SQLite storage; incoming HTTP requests and outgoing HTTP server responses use their separate typed transport path).
- `json` must be a valid UTF-8 RFC 8259 JSON object string (`NULL` or `""` is accepted as `{}` for zero-argument operations). Duplicate JSON keys, embedded NUL bytes in string parameters, trailing tokens, inputs larger than 32 MiB, and nesting deeper than 64 levels are rejected explicitly.
- Returns a `malloc`-owned, NUL-terminated UTF-8 JSON string of the form:
  - Success: `{"ok": <value>}`
  - Failure: `{"error": "<code>: <detail>"}`
- Returns `NULL` only on unrecoverable memory allocation failure. The caller releases the returned buffer with `free()`.
- Thread-safe across concurrent request worker threads (`pthread_once` libcurl initialization, `CURLOPT_NOSIGNAL = 1L`, mutex-protected TCP handle table released during blocking I/O, no mutable global request buffers).

## Security & Trust Model

- **Trusted resources only:** Filesystem (`fs.*`), path (`path.*`), and command (`cmd.run`) operations are intended strictly for trusted, application-chosen roots and executables.
- **Rooted filesystem enforcement:** Every `fs.*` operation and `path.resolve_rooted` requires an absolute, existing `root` directory (canonicalized once with `realpath`) and a relative `path`. Traversal walks component-by-component with `openat(..., O_NOFOLLOW | O_DIRECTORY | O_CLOEXEC)`, rejecting `..`, leading `/`, backslashes `\`, intermediate or leaf symlinks, and non-regular files (FIFOs opened with `O_NONBLOCK` and rejected via `fstat` without blocking).
- **Atomic writes & upload staging:** `fs.write` writes to a random `.rf_tmp_*` sibling inside the target directory, optionally calls `fsync`, and atomically commits with `renameat` (`overwrite: true`) or `linkat` + `unlinkat` (`overwrite: false`). Uploads stage to random 128-bit hex `<id>.part` files (`0600`) with FIPS 180-4 SHA-256 digests and sanitized metadata filenames, never using user-supplied filenames as storage paths.
- **Bounded outgoing HTTP(S):** Powered by `libcurl`. Restricts initial and redirect protocols strictly to `http` and `https`, disables redirects by default (`follow_redirects: false`), enforces TLS peer + host verification (`CURLOPT_SSL_VERIFYPEER = 1L`, `CURLOPT_SSL_VERIFYHOST = 2L`), validates request headers against CR/LF injection, and aborts transfers immediately when deadlines or body/header byte caps are exceeded.
- **Argv-only command execution:** `cmd.run` invokes executables directly via `posix_spawn` (never `/bin/sh -c`), defaults to an empty environment (`inherit_env: false`) and explicit paths (`search_path: false`), isolates children in their own process group (`POSIX_SPAWN_SETPGROUP`) so timeouts terminate child and grandchild processes cleanly with `SIGKILL` + `waitpid`, and fails explicitly on stdout/stderr cap violations by default.

## Typed Error Mapping

`platform/Effects.roc` parses every `"<code>: <detail>"` error envelope into `Effects.Error`:

| Wire prefix | Roc `Effects.Error` variant | Typical trigger |
| --- | --- | --- |
| `invalid_argument` | `InvalidArgument(Str)` | Missing/wrong-type field, cap out of range, bad header, multi-range request |
| `unsupported_operation` | `UnsupportedOperation(Str)` | Unknown effect operation name |
| `timeout` | `Timeout(Str)` | HTTP, command, or TCP deadline exceeded |
| `limit_exceeded` | `LimitExceeded(Str)` | Body, header, file, chunk, stdout/stderr, parts, entries, redirect, or handle cap exceeded |
| `path_escape` | `PathEscape(Str)` | `..`, absolute path, backslash, or symlink inside rooted path |
| `not_found` | `NotFound(Str)` | Missing file, executable, staged upload ID, or closed TCP handle |
| `already_exists` | `AlreadyExists(Str)` | Target exists when `overwrite: false` |
| `permission_denied` | `PermissionDenied(Str)` | OS `EACCES` / `EPERM` |
| `network_error` | `NetworkError(Str)` | DNS failure, connection refused, socket reset |
| `tls_error` | `TlsError(Str)` | TLS handshake or certificate verification failure |
| `io_error` | `IoError(Str)` | Read/write/fsync error, SHA-256 mismatch, busy TCP handle |
| `multipart_error` | `MultipartError(Str)` | Invalid boundary, missing `Content-Disposition`, truncated multipart body |
| `protocol_error` | `ProtocolError(Str)` | Disallowed URL scheme (e.g. `file://`) or redirect to disallowed scheme |
| `utf8_error` | `Utf8Error(Str)` | Non-UTF-8 bytes returned when `utf8` encoding was requested |
| *(Roc-side)* | `HostDecodeError(Str)` | Malformed JSON envelope, invalid Base64, or schema mismatch |

## Operations & Resource Caps

### 1. Outgoing HTTP(S)

- **`http.request`** (`Effects.http_request!`, `Effects.http_request_bytes!`, `Effects.http_get!`)
  - Request fields: `method` (default `"GET"`), `url` (required, `http://` or `https://`), `headers` (`[{name, value}]`), `body` or `body_base64` (mutually exclusive), `connect_timeout_ms`, `timeout_ms`, `max_response_bytes`, `max_header_bytes`, `follow_redirects` (default `false`), `max_redirects` (default `0`; must be `0` when `follow_redirects: false`), `ca_bundle` (optional PEM CA path), `response_encoding` (`"utf8"` or `"base64"`).
  - Response: `{ status, effective_url, headers, body, body_base64, bytes, redirects, duration_ms }`.
  - Note: When enabling `follow_redirects: True` in Roc from `Effects.http_default_request`, also set `max_redirects` (e.g. `max_redirects: 5`), since the default is `0`.
- **`http.download`** (`Effects.http_download!`, `Effects.http_default_download_request`)
  - Streams an outgoing HTTP(S) response body directly into a private same-directory temporary file (`.rf_tmp_<24hex>.dl`) inside a trusted rooted destination (`root` + `path`, both supporting binary-safe `OsPath`) without buffering the full payload in RAM or JSON.
  - Reuses the exact same pooled `libcurl` client (`http_pool.h`), native CA trust (`CURLSSLOPT_NATIVE_CA`, `ROC_WEB_CA_BUNDLE`, optional `ca_bundle`), TLS peer/host verification, and `http,https`-only protocol/redirect restrictions as `http.request` (no second network stack).
  - Request fields: `method` (default `"GET"`), `url`, `headers`, optional `body`/`body_base64`, `root` (`Str | OsPath`), `path` (`Str | OsPath`), `connect_timeout_ms`, `timeout_ms`, `max_bytes` (default `16 MiB`, hard ceiling `256 MiB`), `max_header_bytes`, `follow_redirects` (default `false`), `max_redirects`, `ca_bundle`, `overwrite` (default `false`), `create_dirs` (default `false`), `sync` (default `true`), `only_on_2xx` (default `true`), `expected_sha256` (optional 64-hex digest).
  - Computes FIPS 180-4 SHA-256 incrementally while streaming; automatically rewinds and truncates the temp file if a followed redirect emits an intermediate body; fails and unlinks the temp file on any deadline, `max_bytes` overflow, network/TLS error, non-2xx status (when `only_on_2xx: true`), or SHA-256 mismatch without creating or clobbering the destination file.
  - Response: `{ status, effective_url, headers, path, os_path, bytes, sha256, redirects, duration_ms }`.

### 2. Binary-Safe `OsPath`, Enriched Rooted Filesystem, Upload Staging & Range Downloads

- **True binary-safe `OsPath` representation (`Effects.OsPath`)**:
  - Tagged union `[Utf8(Str), UnixBytes(List(U8)), WindowsU16s(List(U16))]`.
  - Valid Unicode values canonicalize to `Utf8(Str)` across platforms (`Effects.os_path_unix_bytes`, `Effects.os_path_windows_u16s`); non-UTF-8 Unix byte sequences (`UnixBytes`) and unpaired Windows UTF-16 surrogates (`WindowsU16s`) roundtrip losslessly through `fs.read`, `fs.write`, `fs.stat`, `fs.list`, `fs.delete`, `http.download`, `path.cwd`, and `path.temp_dir`.
  - Wire JSON encoding: `{"encoding":"utf8","utf8":"..."}`, `{"encoding":"unix_bytes","bytes_base64":"..."}`, or `{"encoding":"windows_u16s","u16s":[...]}` (plain JSON strings remain accepted for backwards compatibility).
  - Pure Roc helpers: `os_path_utf8`, `os_path_unix_bytes`, `os_path_windows_u16s`, `os_path_to_str_try`, `os_path_display` (lossy `U+FFFD` replacement for UI/logging only), `os_path_join_utf8`, `os_path_join_bytes`, `os_path_filename`, `os_path_ext`.
  - Cross-platform lowering rules: valid `WindowsU16s` lowers to UTF-8 on Unix while unpaired surrogates are rejected with `InvalidArgument`; valid `UnixBytes` lowers to UTF-16 on Windows while non-UTF-8 Unix bytes are rejected with `InvalidArgument`.
- **`fs.read`** (`Effects.fs_read_text!`, `Effects.fs_read_bytes!`, `Effects.fs_read_os_bytes!`): `{ root, path, max_bytes, encoding }` -> `{ path, os_path, content, content_base64, bytes, mtime_ms }`.
- **`fs.write`** (`Effects.fs_write_text!`, `Effects.fs_write_bytes!`, `Effects.fs_write_os_bytes!`): `{ root, path, content | content_base64, max_bytes, create_dirs, overwrite, sync }` -> `{ path, os_path, bytes }`.
- **`fs.stat`** (`Effects.fs_stat!`, `Effects.fs_metadata!`): `{ root, path }` -> `{ exists, kind, size, mtime_ms, atime_ms, created_ms, has_created_time, readable, writable, executable, os_path }` (`kind`: `"file" | "dir" | "symlink" | "other" | "none"`). Intermediate symlinks fail with `PathEscape`.
- **`fs.list`** (`Effects.fs_list!`, `Effects.fs_list_os!`): `{ root, path, max_entries }` -> `{ entries: [{ name, os_name, kind, size, mtime_ms, atime_ms, created_ms, has_created_time, readable, writable, executable }] }` (sorted deterministically by raw entry bytes/units; preserves non-UTF-8 entries via `os_name` with lossy `name` for display; fails with `LimitExceeded` if directory contains more than `max_entries`).
- **`fs.delete`** (`Effects.fs_delete!`, `Effects.fs_delete_os!`): `{ root, path, remove_empty_dir }` -> `{ deleted, path }`. Refuses symlinks and root itself.
- **`fs.stage_upload`** (`Effects.fs_stage_upload_bytes!`, `Effects.fs_stage_upload_text!`): `{ staging_root, content | content_base64, original_filename, content_type, max_bytes, allowed_extensions }` -> `{ id, staged_filename, safe_name, content_type, bytes, sha256 }`.
- **`fs.commit_upload`** (`Effects.fs_commit_upload!`): `{ staging_root, id, dest_root, dest_path, expected_sha256, overwrite, create_dirs }` -> `{ path, bytes, sha256 }`. Uses same-filesystem atomic rename/link with cross-device (`EXDEV`) copy fallback.
- **`fs.discard_upload`** (`Effects.fs_discard_upload!`): `{ staging_root, id }` -> `{ discarded, id }`.
- **`fs.cleanup_uploads`** (`Effects.fs_cleanup_uploads!`): `{ staging_root, max_age_ms, max_delete }` -> `{ deleted, scanned }`. Removes stale valid-ID `.part` regular files older than `max_age_ms`.
- **`fs.range_download`** (`Effects.fs_range_download!`, plus `Effects.range_download_headers` / `Effects.range_download_message`):
  - Application authorizes access first, then passes `{ root, path, range_header, if_range, if_none_match, max_chunk_bytes, content_type, download_name, inline, head_only, clamp_range }`.
  - Returns `{ status, start, end, bytes, content_length, total_size, content_range, accept_ranges, etag, mtime_ms, content_type, content_disposition, body_base64 }`.
  - Supports `200 OK`, `206 Partial Content` (`bytes=A-B`, open-ended `bytes=A-` clamped cleanly to `max_chunk_bytes`, suffix `bytes=-N`), `304 Not Modified` (`If-None-Match` with strong/weak/`*` matching), `416 Range Not Satisfiable` (`bytes */total`), `If-Range` strong ETag check (falls back to `200` on mismatch), and `HEAD` (`head_only: true`, skipping body read).

### Bounded Name & Relative Path Validation Examples

Applications constructing relative filenames or paths from untrusted input should validate bounds and cross-platform segment safety before passing them into rooted filesystem or download effects:

```roc
# Validate a single filename segment (<= 64 bytes; rejects dotfiles, slashes,
# control chars, trailing dots/spaces, and Windows reserved names like CON.txt).
safe_name = Effects.validate_bounded_name(user_slug, 64)?

# Validate a bounded cross-platform relative child path (<= 4096 bytes; rejects
# absolute paths, empty '//' segments, '.', '..', dotfiles, '\', ':', NUL).
safe_rel = Effects.validate_bounded_relative_path("exports/${safe_name}", 4096)?

# Pair with trusted rooted storage or streaming HTTP download:
dl = Effects.http_download!({
	..Effects.http_default_download_request({
		url: trusted_artifact_url,
		root: Effects.os_path_utf8(storage_root),
		path: Effects.os_path_utf8(safe_rel),
	}),
	max_bytes: 33554432,
	expected_sha256: Some(expected_digest),
})?
```

### 3. Multipart Form-Data Parsing

- **`multipart.parse`** (`Effects.multipart_parse!`):
  - Request: `{ content_type, body | body_base64, max_body_bytes, max_parts, max_header_bytes, max_part_bytes }`.
  - Response: `{ boundary, parts: [{ name, filename, content_type, headers, bytes, text, data_base64 }] }`.
  - Binary-safe (`memchr`/`memcmp`, preserves embedded NUL and arbitrary non-UTF-8 bytes in file parts; handles CRLF/LF, quoted boundaries, preambles, and epilogues; rejects truncated bodies missing `--<boundary>--`).

### 4. Bounded Command Execution

- **`cmd.run`** (`Effects.cmd_run!`, `Effects.cmd_run_bytes!`):
  - Request: `{ program, args, cwd, cwd_root, env, inherit_env, search_path, stdin | stdin_base64, timeout_ms, max_stdout_bytes, max_stderr_bytes, truncate_output, encoding }`.
  - Response: `{ exit_code, signal, stdout, stderr, stdout_base64, stderr_base64, stdout_truncated, stderr_truncated, duration_ms }`.
  - Non-zero process exit codes return inside `{"ok": ...}` with captured stdout/stderr so callers can inspect exit status; spawn failures, timeouts, and output cap violations (when `truncate_output: false`) return `{"error": ...}`.

### 5. Bounded TCP Client

- **`tcp.exchange`** (`Effects.tcp_exchange!`, `Effects.tcp_exchange_bytes!`): Leak-proof single round-trip (`connect -> write -> optional shutdown_write -> bounded read -> close`). Supports `read_until_eof` or `delimiter`.
- **`tcp.connect` / `tcp.write` / `tcp.read` / `tcp.close`** (`Effects.tcp_connect!`, `Effects.tcp_write_text!`, `Effects.tcp_write_bytes!`, `Effects.tcp_read_text!`, `Effects.tcp_read_bytes!`, `Effects.tcp_close!`): Multi-turn sessions backed by a 64-slot generational handle table. `tcp.read` with `delimiter` uses `MSG_PEEK` so bytes past the delimiter remain unread for subsequent reads.

### 6. Environment, Paths, Time & Independent Stdout / Stderr

- **`env.get`** (`Effects.env_get!`): Read-only lookup returning `{ name, found, value }`.
- **`env.list`** (`Effects.env_list!`): Bounded prefix-filtered sorted listing returning `{ entries: [{ name, value }] }`.
- **`path.cwd`** (`Effects.path_cwd!`, `Effects.os_path_cwd!`), **`path.temp_dir`** (`Effects.path_temp_dir!`, `Effects.os_path_temp_dir!`): Emit both lossy `"path"` and binary-safe `"os_path"`.
- **`path.resolve_rooted`** (`Effects.path_resolve_rooted!`): Validates root and relative path without following symlinks -> `{ root, relative, resolved, exists }`.
- **`path.join`** (`Effects.path_join!`): Joins relative segments rejecting `..`, absolute segments, and `\`.
- **`path.inspect`** (`Effects.path_inspect!`): Lexical `{ path, normalized, dirname, basename, stem, extension, is_absolute }`.
- **`time.now`** (`Effects.time_now!`): `{ unix_seconds, unix_millis, unix_nanos, monotonic_millis, monotonic_nanos }`.
- **`time.sleep`** (`Effects.time_sleep!`): Bounded monotonic `nanosleep` loop (`<= 30,000 ms`) -> `{ slept_ms }`.
- **`stdout.write` / `stderr.write`** (`Effects.stdout_write!`, `Effects.stdout_line!`, `Effects.stdout_write_bytes!`, `Effects.stderr_write!`, `Effects.stderr_line!`, `Effects.stderr_write_bytes!`):
  - Independent stream serialization via separate `rf_stdout_lock` and `rf_stderr_lock` (`uv_mutex_t`) so writes to `stderr` never block on `stdout` and vice versa.
  - Binary-safe raw `write(STDOUT_FILENO / STDERR_FILENO)` on POSIX and `WriteFile(STD_OUTPUT_HANDLE / STD_ERROR_HANDLE)` on Windows (preserves NUL and arbitrary non-UTF-8 bytes; `append_newline: true` writes content + `\n` atomically in a single write call).
  - Hard per-write ceiling: `4 MiB`.

### Hard Resource Caps Summary

| Resource | Default | Hard ceiling |
| --- | --- | --- |
| JSON input envelope | — | 32 MiB, depth 64 |
| HTTP connect / total timeout | 5,000 ms / 15,000 ms | 60,000 ms / 120,000 ms |
| HTTP request / response body (`http.request`) | — / 1 MiB | 16 MiB / 16 MiB |
| HTTP streaming download (`http.download`) | 16 MiB | 256 MiB |
| HTTP response headers | 64 KiB, 128 headers | 256 KiB, 128 headers |
| HTTP redirects | `false` (`0`) | 10 (opt-in only) |
| Rooted FS read / write / upload / range chunk | 1 MiB | 16 MiB |
| Rooted FS `fs.list` / `fs.cleanup_uploads` | 256 | 4,096 |
| Multipart body / part / headers / parts | 2 MiB / 1 MiB / 8 KiB / 64 | 16 MiB / 16 MiB / 64 KiB / 512 |
| Command timeout / stdout / stderr / stdin | 5,000 ms / 256 KiB / 256 KiB / — | 60,000 ms / 4 MiB / 4 MiB / 4 MiB |
| Command argv / env items | — | 256 / 256 |
| TCP connect / I/O timeout / read / write | 5,000 ms / 10,000 ms / 256 KiB / — | 60,000 ms / 120,000 ms / 4 MiB / 4 MiB |
| Concurrent open TCP handles | — | 64 |
| `env.list` entries | 256 | 1,024 |
| `time.sleep` duration | — | 30,000 ms |
| `stdout.write` / `stderr.write` payload | — | 4 MiB |

## Candid Platform Limits & Portability Notes

1. **Full cross-platform implementation (macOS, Linux glibc/musl, Windows x64 — zero stubs):** `native/effects.c` implements all 30 operations natively across POSIX (macOS arm64/x86-64, Linux glibc and musl) and Windows x64 (`_WIN32` / MSVC / MinGW) with zero POSIX-only headers in the Windows build:
   - Windows rooted filesystem (`fs.*`, `http.download`, `path.resolve_rooted`): UTF-16 `CreateFileW` with `FILE_FLAG_OPEN_REPARSE_POINT` (preserving unpaired UTF-16 surrogates losslessly via `OsPath`), component-wise `FILE_ATTRIBUTE_REPARSE_POINT` rejection (blocking NTFS symlinks and junctions), `GetFinalPathNameByHandleW` containment checks, `GetFileType == FILE_TYPE_DISK`, `MoveFileExW` atomic writes/commits, `BCryptGenRandom`, and DOS reserved-name / colon / ADS filtering.
   - Windows command execution (`cmd.run`): powered by pinned `libuv` (`uv_loop_init`, `uv_spawn`, `uv_pipe_t`, `uv_timer_t`, `uv_write`, `uv_read_start`, `uv_process_kill`) with deterministic `uv_walk` + `uv_close` + `uv_run` + `uv_loop_close` process/pipe/timer teardown on success, spawn failure, output-cap overflow, and timeout. Note that `uv_process_kill` on Windows terminates the direct child (`TerminateProcess`) while closing parent pipes immediately so grandchildren cannot hang the call, whereas POSIX uses `POSIX_SPAWN_SETPGROUP` + `kill(-pid, SIGKILL)` to terminate the entire process group.
   - Windows TCP (`tcp.*`): Winsock2 (`<winsock2.h>`, `<ws2tcpip.h>`, `WSAStartup` via `InitOnceExecuteOnce`, `WSAPoll`, `SRWLOCK`, `MSG_PEEK` delimiter framing).
   - Windows environment/paths/time/stdio (`env.*`, `path.*`, `time.*`, `stdout.write`, `stderr.write`): `GetEnvironmentVariableW`, `GetEnvironmentStringsW`, `GetCurrentDirectoryW`, `GetTempPathW`, `GetSystemTimeAsFileTime`, `QueryPerformanceCounter`, `Sleep`, `GetStdHandle` + `WriteFile`.
   - Verification note: On this macOS host, the Windows x64 `_WIN32` code path is cross-compiled with strict `-std=c11 -Wall -Wextra -Werror` against the vendored `libcurl` + `libuv` headers (verified zero POSIX-only headers), and the exact `libuv` `cmd.run` process/pipe backend is executed live under ASan+UBSan (`-DRF_EFFECTS_USE_UV_CMD`); native Win32 runtime execution is validated on the Windows x64 CI lane.
2. **OS filesystem limits for non-UTF-8 paths & creation timestamps:**
   - **macOS APFS:** While `OsPath` and `native/effects.c` preserve arbitrary non-NUL `UnixBytes` all the way to POSIX syscalls (`openat`, `fstatat`, `readdir`, `unlinkat`), Apple's APFS kernel VFS itself rejects invalid UTF-8 filenames with `EILSEQ` (`errno 92`, surfaced as `IoError`). Linux filesystems such as `ext4` and `tmpfs` accept arbitrary non-NUL byte filenames and roundtrip `UnixBytes` end-to-end.
   - **Creation timestamps (`created_ms`):** Populated (`Some(ms)`) on macOS (`st_birthtimespec`) and Windows (`ftCreationTime`). On Linux POSIX `stat()`, `struct stat` does not expose birthtime, so `has_created_time` is `false` and `FileMetadata.created_ms` returns `None`.
   - **Symlink permissions:** `fs.stat` and `fs.list` inspect links with `AT_SYMLINK_NOFOLLOW` and report `readable/writable/executable = false` for symlinks without following targets.
2. **Synchronous DNS in `tcp.*`:** `tcp.connect` and `tcp.exchange` resolve hostnames with `getaddrinfo()`, which does not support a portable timeout while blocked inside the system resolver. Once resolved, TCP connect, write, and read enforce strict monotonic deadlines. (`http.request` delegates DNS resolution to libcurl.)
3. **In-memory buffering & JSON/Base64 wire overhead:** All payloads crossing `Host.perform! : Str, Str => Str` are buffered in memory within hard caps (up to 16 MiB for HTTP/FS/range/multipart, 4 MiB for command/TCP) and binary payloads incur ~33% Base64 encoding overhead. Large file delivery should use bounded `fs.range_download` chunks or the host's dedicated streaming file path (`Host.file!`).
4. **No built-in SSRF IP blocklist:** Outgoing `http.request` and `tcp.*` permit loopback and private network addresses so applications can reach internal services and local test fixtures. Applications accepting user-supplied destinations must validate host/IP allowlists before invoking network effects.
5. **Process-wide `SIGPIPE` on Linux subprocess stdin:** macOS sets `SO_NOSIGPIPE` on sockets and `F_SETNOSIGPIPE` on stdin pipes; Linux passes `MSG_NOSIGNAL` on TCP `send()`, while writing to an early-exiting child's stdin pipe assumes the server host ignores `SIGPIPE` (`SIG_IGN`), which is standard for POSIX network servers.
6. **`cwd` spawning portability:** On POSIX, macOS >= 26 uses POSIX.1-2024 `posix_spawn_file_actions_addfchdir`; older macOS and glibc >= 2.29 use `posix_spawn_file_actions_addfchdir_np`; other POSIX libcs (such as musl) fall back to `fork()` + `fchdir()` + `execve`/`execvpe` when `cwd` is requested. On Windows, `libuv` passes the validated UTF-8 `cwd` directly to `uv_spawn`.
7. **libcurl TLS backend behavior:** `http.request` supports both libcurl < 7.85 (`CURLOPT_PROTOCOLS`) and >= 7.85 (`CURLOPT_PROTOCOLS_STR`, including the project's vendored curl 8.23.0 + OpenSSL). When linked against older macOS SecureTransport libcurl builds, custom `ca_bundle` PEMs require a distinct CA certificate (`CA:TRUE`) signing a server leaf certificate (`CA:FALSE`, `extendedKeyUsage=serverAuth`, `subjectAltName`).
8. **Single-range downloads only:** `fs.range_download` rejects multi-range `Range` headers (`bytes=0-1, 4-5`) with `InvalidArgument` to avoid `multipart/byteranges` amplification.
9. **Process-lifetime libcurl init:** `curl_global_init` is invoked once via `pthread_once` / `InitOnceExecuteOnce` and intentionally not torn down while worker threads may remain active.
10. **Platform wiring:** `platform/Effects.roc` is ready for inclusion in `platform/main.roc`'s `exposes` list by the platform coordinator.

## Running Verification

```sh
python3 tests/effects_e2e.py
```

This runs five stages against live local HTTP, HTTPS/TLS (ephemeral CA + leaf certificate), and TCP servers:
1. Native C11 (`-Wall -Wextra -Werror -Wpedantic -Wshadow -Wformat=2`) + AddressSanitizer/UBSan test suite (`tests/effects_native_test.c`, POSIX `cmd.run`), including an 8-thread concurrency stress test.
2. Native C11 + ASan/UBSan test suite compiled with `-DRF_EFFECTS_USE_UV_CMD` against `libuv`, exercising the exact `uv_spawn`/pipe/timer lifecycle cleanup used on Windows.
3. `roc check platform/Effects.roc`.
4. `roc test platform/Effects.roc` (pure Base64, JSON, error-typing, and response-builder unit tests).
5. Compiled Roc E2E binary (`tests/effects_roc_e2e.roc`) linked against `platform/Effects.roc` + `native/effects.c` + `libcurl`.

### Local file management and process admission

`Effects.fs_mkdir!`, `fs_rename!`, `fs_hard_link!` and `fs_delete_all!` operate under one supplied root and accept OS paths. Recursive removal accepts a maximum entry count and stops at 64 directory levels. A reported error can leave part of the tree removed. The root itself cannot be removed through this API.

Open a bounded file reader with `Effects.file_open_reader!`. `file_read!` and `file_read_line!` advance the same handle. Each result contains bytes and an end-of-file flag. Close it with `file_close!`. Each read is limited to 1 MiB and the process admits up to 64 open file readers. `Effects.host_info!` reports the OS, machine architecture and executable path.

The process admits eight simultaneous child commands by default. Configure `ROC_WEB_CMD_JOBS` (1–128) to change the limit. Excess launches return `CommandSaturated` immediately.
