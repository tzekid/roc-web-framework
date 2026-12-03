# Run a zal server

## Install the compilers

From a checkout, run the same installer that CI uses. It selects Roc 0.1.0 and Zig 0.17.1 for your machine and verifies the hashes in the [compiler manifest](../vendor/toolchains.json). You need Python 3.12 or later and curl.

```sh
python3 tools/toolchain.py .build/compilers
```

The command prints two directories. Add both to your shell's `PATH`, then run `roc version` and `zig version`. On Windows use `python tools/toolchain.py .build/compilers` in an x64 Visual Studio Native Tools prompt. For macOS, install the Xcode command-line tools. On Linux, install the C/C++ toolchain and development headers for your distribution.

## Run the approval queue

Set `EDITOR_PASSWORD` and `READER_PASSWORD` to different, nonempty values in your shell. Run the following from the repository root.

```sh
: "${EDITOR_PASSWORD:?Set a password for the editor}"
: "${READER_PASSWORD:?Set a different password for the reader}"
./zal build examples/approvals/main.roc -o ./approvals
export APPROVALS_EDITOR_AUTH="Basic $(printf '%s' "editor:$EDITOR_PASSWORD" | base64)"
export APPROVALS_READER_AUTH="Basic $(printf '%s' "reader:$READER_PASSWORD" | base64)"
ROC_WEB_DB=approvals.db ./approvals
```

The example uses browser HTTP Basic authentication and a form token. Use HTTPS when accessing it off loopback. The editor can create a request and download its private attachment. Readers can watch the queue. SQLite commits the form, attachment and revision in one transaction. Repeating the same command key returns the stored result. A reconnecting event stream resumes from its last revision. The reader receives a Datastar-compatible HTML fragment in the event stream. The form also works with JavaScript disabled.

## Runtime settings

| Setting | Behaviour |
| --- | --- |
| `ROC_WEB_PORT`, `ROC_WEB_ADDRESS` | Listen on the configured TCP endpoint, defaulting to `127.0.0.1:8080`. |
| `ROC_WEB_CERT`, `ROC_WEB_KEY` | Load a PEM certificate chain and its matching private key. |
| `ROC_WEB_DB` | SQLite database path used by the storage effects. |
| `ROC_WEB_PUBLIC` | Optional directory mounted under `/assets/`. |
| `ROC_WEB_FILES` | Root for relative paths passed to `Web.file` after application authorization. |
| `ROC_WEB_METRICS`, `ROC_WEB_ACCESS_LOG` | Optional exact metrics path and JSON access logging (`1`). |
| `ROC_WEB_WORKERS`, `ROC_WEB_CMD_JOBS` | Bound application worker threads and concurrent child commands. |
| `ROC_WEB_BODY_BYTES`, `ROC_WEB_CONNECTIONS`, `ROC_WEB_JOBS` | Set the inbound body, connection and admitted job limits. |

## Operations

To rehearse a schema change, set `ROC_WEB_REHEARSE=1` when you start the server. It applies the app's migrations to a database copy and exits before binding the listener. [Storage guide](storage.md)

Use `ROC_WEB_STREAM_PATH` when the handler needs the first part of a request body before the rest arrives. For a large file, stage the upload and inspect its metadata before publishing it. [Transport](transport.md) · [Upload staging](upload.md)

For automatic certificates, set `ROC_WEB_ACME_DIRECTORY` to the directory URL and supply `ROC_WEB_ACME_DOMAIN`, `ROC_WEB_ACME_STATE` and `ROC_WEB_ACME_HTTP01_PORT`. The HTTP-01 listener must be reachable on public port 80. The app reloads the matching certificate and key after renewal. [Protocol checks](protocol-conformance.md)

## Verify a change

Run `./zal verify` for the application, session, migration, authoring and storage journeys. Add `--reload` to test replacement of live code generations. On a development Mac, `--qualification` also exercises stream retirement, the simulated disk and scheduler, protocol comparison, upload staging, browser passkeys and transport sanitizers. Browser tests use `npm ci --prefix tests`, `npx --prefix tests playwright install chromium webkit`, then `./zal verify --browsers`. The compiler, CMake and native development libraries are needed for the development suites that compile independent fixtures.
