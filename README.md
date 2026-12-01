# Roc web framework

Write a web application in Roc and link it with a Zig host. The host uses libuv, llhttp, nghttp2, OpenSSL and SQLite. A single listener supports HTTP/1.1 and prior-knowledge HTTP/2. With a certificate it negotiates HTTP/1.1 or HTTP/2 through ALPN.

## Run an application

Install Roc 0.1.0, Zig 0.17.1, Python 3.12 or newer, CMake, Perl, curl and a native C/C++ toolchain. The first build fetches and verifies the native sources in [the dependency lock](vendor/sources.json).

```sh
./web new my-app
./web build my-app/main.roc -o ./my-server
ROC_WEB_PORT=8080 ./my-server
```

Open <http://127.0.0.1:8080/>. Set `ROC_WEB_PORT=0` to have the OS assign a port. The server prints `LISTEN <port>` when it is ready. Set `ROC_WEB_ADDRESS` to choose another listening address. `./web dev my-app/main.roc` starts the loopback development listener. It loads a successful Roc rebuild on the next request. Each code generation owns its own initialized context. Active requests and event streams pin their generation until release.

## Approval queue example

```sh
./web build examples/approvals/main.roc -o ./approvals
export APPROVALS_EDITOR_AUTH="Basic $(printf '%s' "editor:$EDITOR_PASSWORD" | base64)"
export APPROVALS_READER_AUTH="Basic $(printf '%s' "reader:$READER_PASSWORD" | base64)"
ROC_WEB_DB=approvals.db ./approvals
```

Set the two password variables to different, nonempty values of your choice before running those commands. The example uses browser HTTP Basic authentication and a form token. Use HTTPS when accessing it off loopback. The editor can create a request and download its private attachment. Readers can watch the queue. SQLite commits the form, attachment and revision in one transaction. Repeating the same command key returns the stored result. A reconnecting event stream resumes from its last revision.

## Runtime settings

| Setting | Behaviour |
| --- | --- |
| `ROC_WEB_PORT`, `ROC_WEB_ADDRESS` | Listen on the configured TCP endpoint, defaulting to `127.0.0.1:8080`. |
| `ROC_WEB_CERT`, `ROC_WEB_KEY` | Load a PEM certificate chain and its matching private key. |
| `ROC_WEB_DB` | SQLite database path used by the storage effects. |
| `ROC_WEB_PUBLIC` | Optional directory mounted under `/assets/`. |
| `ROC_WEB_FILES` | Root for relative paths passed to `Web.file` after application authorization. |
| `ROC_WEB_METRICS`, `ROC_WEB_ACCESS_LOG` | Optional exact metrics path and JSON access logging (`1`). |
| `ROC_WEB_BODY_BYTES`, `ROC_WEB_CONNECTIONS`, `ROC_WEB_JOBS` | Set the inbound body, connection and admitted job limits. |

The [parity ledger](docs/parity.md) defines the release criteria. The native CI workflow exercises a compiled application. Work toward complete platform and roadmap parity is ongoing.
