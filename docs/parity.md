# Release acceptance

The reference implementation uses Roc 0.1.0 and Zig 0.17.1. Acceptance concerns the behaviour visible to an application or operator. Source compatibility with an upstream platform is a separate contract.

| Area | Release exercise |
| --- | --- |
| Lifecycle and scheduling | Start with immutable context, exercise concurrent handlers, saturate admission, disconnect clients, stop accepting, drain and call the shutdown hook once. |
| HTTP | Compare HTTP/1.1, h2c prior knowledge and HTTP/2 over TLS for binary request/response, decoded header limits, flow control, idle work, connection shutdown and port-zero startup. |
| Storage | Prepare typed queries against the real schema. Bound rows, parameters, leases and result bytes. Roll back failed writes. Retry a command after losing its response and recover its original result. |
| Migrations | Rehearse on a copy, upgrade past a skipped release, reject changed history, back up and restore. Run deterministic Roc ledger transforms. Exercise disk-full and sync faults through a simulated SQLite VFS. |
| SQL values | Test nullability, nested lists/records and discriminator-backed Roc tag unions. Reject an unknown variant or malformed nested value with a field location. |
| Routes and templates | Compile composable route groups, reject ambiguous method/path pairs and generate reverse URLs. Type-check template contexts, partials and independently renderable fragments. |
| Developer loop | Install on a clean machine, generate an app, catch a broken query/template at its source line and continue serving the last good build. Check the development inspector, markup swaps and generation-safe in-process Roc reload. |
| SSE and publication | Park idle streams without reserving a worker. Publish without a request, commit revisions atomically, replay by cursor, surface retention gaps, and prevent slow subscribers from blocking healthy clients. |
| Uploads and files | Stage multipart files under byte/disk limits. Clean up after interruption, authorize a private attachment, and exercise HEAD, validators, byte ranges, content negotiation and cancellation. |
| Compression | Negotiate gzip, Brotli and zstd, vary caches correctly, preserve identity ranges and already encoded bodies. Exercise streaming Brotli for SSE. |
| General effects | Exercise outgoing HTTPS, TCP, argument-vector commands, separate bounded stdout/stderr, environment, filesystem paths, wall clock and sleep. |
| Observability | Check privacy-preserving JSON access logs, dropped-log accounting and finite-label OpenMetrics for ordinary, rejected, streamed and disconnected requests. |
| Packaging | Run native macOS arm64/x86-64, Linux musl arm64/x86-64, baseline x86-64 without AVX2, and native Windows x64. Inspect runtime linkage and prebuilt archive provenance. |
| Direct edge | Load operator certificates and exercise ACME staging issuance, renewal and graceful rotation. |
| Capacity | Compare static serving with Caddy, Go FileServer and tower-http. Measure idle keep-alive and SSE separately at 10k, 100k and 1M on suitably sized hosts. Record measured ceilings, kernel memory and latency. |
| Protocol and reactor | Check ordinary fragmented input, trailers, pipelining and h2c. Compare libuv with a simulator-driven native reactor when matched profiles attribute an appreciable cost to the loop. |

Sources: [basic-webserver](https://github.com/roc-lang/basic-webserver/tree/02929fa1bd41494e90960cdff0fa5bc46410e555), [Roux roadmap](https://github.com/Eldhus/roux/blob/bf4a65b25a0cfbe8095a87cabf8e004583a77681/README.md#the-road-ahead), [Fourneau roadmap](https://github.com/Eldhus/fourneau/blob/566c098bb28ff2bd24a45dee594910dcd47cc6c3/README.md#the-road-ahead).

## Roux roadmap coverage

The first published bullet contains uploads and file responses. The numbered list preserves the order of the eleven upstream bullets.

1. **Uploads and file responses.** Raw and multipart staging use private files, bounded storage and request-scoped publication. `Web.file` serves an authorized relative path under the configured file root. Public assets and private downloads share range and validator handling. [Upload contract](upload.md) · [File exercise](../tests/files.py)
2. **Baseline x86-64 musl.** The baseline release targets the original x86-64 instructions. A full-system guest checks CPU flags, start-up, binary requests and graceful shutdown. [Guest verifier](../tests/baseline/main.go)
3. **Development inspector.** `/_dev` shows the serving generation, build diagnostics, route and template catalogs, SQLite schema, active streams and scheduler counters. Production builds omit the inspector. [Development listener](../tools/hot.py) · [Inspector exercise](../tests/reload.py)
4. **Application shutdown.** Signals and application-initiated stop drain the listener, retire the app generation, invoke its shutdown hook and return the chosen exit code. The supervisor enforces drain and hook deadlines independently. [Lifecycle exercise](../tests/lifecycle.py)
5. **Roc ledger transformations.** Schema startup invokes a content-hashed Roc row transform in the same SQLite transaction as the ledger step. Rehearsal exercises a private copy. [Upgrade and rollback exercise](../tests/transforms.py)
6. **Nested SQL results.** Typed query generation checks JSON-shaped records, nested lists, nullable values and field-level errors against the declared shape. [Storage tests](../tests/storage_e2e.py)
7. **SQL tag unions.** The typed query generator reads and writes discriminated multi-column SQL rows and tagged JSON values. It rejects unknown variants and enforces row cardinality. [Generator](../tools/db.py) · [Normalized union and upgrade exercise](../tests/sql_unions_e2e.py)
8. **Roc hot reload.** Development builds load compiled generations into one process. In-flight requests and streams retain the generation they entered. Compatible edits to a hot template replace bytecode without re-running application startup. [Reload exercise](../tests/reload.py) · [Hot template exercise](../tests/view_hot_e2e.py)
9. **Composable route data.** The generator composes route groups, checks ambiguous declarations, emits dispatch and typed reverse URLs, and reports errors against the source. [Route generator](../tools/routes.py) · [Authoring exercises](../tests/authoring_test.py)
10. **Publication outside requests.** A database command can atomically append a durable revision. An application can publish through the same feed from its background work. Readers resume by epoch and revision, recheck authorization, and receive distinct gap or reset outcomes. [Live API](../platform/Live.roc) · [Lost-response and restart exercise](../tests/approvals.py)
11. **Simulated SQLite storage.** An in-memory VFS models writes, sync boundaries and crashes. A separate fault suite exercises the native storage implementation using real files. The simulator checks atomicity of data and its corresponding revision across 1,000 seeded cuts. [Disk simulator](../tests/disk_sim.c) · [Storage exercise](../tests/storage_e2e.py)

## Fourneau research coverage

- **Static file comparisons.** Exercise identical bytes, range, cache revalidation and encoding across the framework, Caddy, Go FileServer and tower-http. [Benchmark and raw results](qualification.md)
- **Differential protocol behavior.** Exercise concurrent H1, prior-knowledge H2, negotiated H2/TLS, fragmented requests, valid trailers, cancellation and response completion using independent clients on owned servers. [Transport exercise](../tests/transport_e2e.py) · [Cross-platform protocol check](../tests/protocols.py)
- **Execution backend.** The shipping host runs the same Zig admission, timer and stream state machine under libuv and deterministic simulated completions. A second kernel backend is an evidence-gated experiment. The measured idle memory slope on Linux was below two KiB per connection or stream. [Scheduler simulation](../native/scheduler.zig) · [Measurements](qualification.md)
- **Idle capacity.** Qualify 10,000, 100,000 and one million H1 connections and parked H2 event streams separately. Each result records the actual achieved count, probes, descriptors, resident memory and clean shutdown. [Capacity runner](../tests/capacity.py) · [Results](../bench/results/linux-heap-recovery.json)
