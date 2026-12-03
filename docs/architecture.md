# How zal serves a page

A zal application exports a context type and a program record with three functions. `init!` creates its context, `respond!` handles a request, and `shutdown!` closes the context. The [hello app](../examples/hello/main.roc) has all three in one file.

```mermaid
flowchart LR
    browser[Browser] <-->|HTTP| host[Zig host]
    host <-->|Request and response| app[Roc handler]
    app <-->|Storage effects| host
    host <-->|Transactions| db[(SQLite)]
```

The host uses libuv for I/O, llhttp for HTTP/1.1 and nghttp2 for HTTP/2. With TLS enabled, OpenSSL negotiates the protocol on the same listener.

## Follow a form submission

1. **Render the form.** The [approval queue](../examples/approvals/main.roc) serves HTML with a title field, file input and submit button. The browser sends the form as a multipart POST to `/approvals`.
2. **Handle the request.** The host accepts the HTTP request and calls `respond!`. The handler checks the editor's authorization and the form token. It reads the fields and submits the storage operation.
3. **Commit the change.** SQLite records the approval, attachment and revision in one transaction. If the editor retries with the same command key, the app returns the recorded result. [Storage contracts](storage.md)
4. **Update the reader.** The reader can reload the page to see the approval. With scripting enabled, the [live client](../examples/approvals/live.js) receives an HTML fragment over an event stream. On reconnect, the server uses the reader's cursor to resume. [End-to-end test](../tests/approvals.py)

## What ships together

| Part | Where to read it |
| --- | --- |
| Typed templates and routes compiled to Roc | [Menu app](../examples/authoring/main.roc) and [authoring guide](authoring.md) |
| The host that runs Roc code and schedules I/O | [Zig host](../native/host.zig) and [transport contract](transport.md) |
| SQLite and the libraries linked into a native build | [Dependency lock](../vendor/sources.json) and [SDK layout](distribution.md) |

The [qualification report](qualification.md) gives hardware, workload and run IDs. The [latency study](durable-latency.md) records how much the same FULL-durability workload varied across runs.

## Open the slides

Read the [ten-slide PDF](zal-slides.pdf) directly on GitHub. For presenter controls and the full design record, open `docs/architecture.html` in your browser. Choose **Present**, then **Print** to export just the slides. To keep just the presentation, save it with this command and open the resulting file. The pictures and navigation travel with it.

```sh
curl -fL https://raw.githubusercontent.com/tzekid/zal/master/docs/architecture.html -o zal-architecture.html
```
