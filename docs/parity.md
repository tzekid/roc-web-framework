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
