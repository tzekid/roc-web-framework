# Release evidence

## Idle service capacity

The Linux ladder launches one compiled Roc server and a separate loopback client on the same ephemeral runner. The HTTP/1.1 fixture completes a request on every socket, keeps it open, and checks that every socket survives the hold. The cleartext HTTP/2 fixture requires an initial SSE data frame on every stream and parks 100 streams per TCP connection. Each size and protocol gets its own runner. The hold lasts two seconds. The client also makes 20 fresh health requests during occupancy and three after disconnect.

| Workload | Reached | Server RSS at peak | Server RSS after disconnect | Peak → final open descriptors |
| --- | ---: | ---: | ---: | ---: |
| H1 keep-alive | 10,000 connections | 20.4 MiB | 6.6 MiB | 10,012 → 12 |
| H1 keep-alive | 100,000 connections | 150.6 MiB | 7.5 MiB | 100,012 → 12 |
| H1 keep-alive | 1,000,000 connections | 1,450.6 MiB | 14.5 MiB | 1,000,012 → 12 |
| H2 event stream | 10,000 streams | 24.5 MiB | 6.9 MiB | 112 → 12 |
| H2 event stream | 100,000 streams | 190.6 MiB | 7.0 MiB | 1,012 → 12 |
| H2 event stream | 1,000,000 streams | 1,850.3 MiB | 7.3 MiB | 10,012 → 12 |

These figures come from the server process on four-logical-CPU Linux runners with about 15 GiB of RAM. Both million-scale cases shut down cleanly. The run exercises parked plaintext sessions. TLS state, WAN latency, sustained application writes and sending a message to every subscriber are separate workloads. The first run exposed pages retained after connections closed. After a large drop in occupancy, a maintenance worker now asks the platform allocator to return unused pages. [Original measurements](../bench/results/linux-idle-capacity.json) · [Heap-recovery measurements](../bench/results/linux-heap-recovery.json) · [Six-job run](https://github.com/tzekid/roc-web-framework/actions/runs/46557334495)

## Static files

Four servers sent the same 8,192-byte file over loopback HTTP/1.1 with identity encoding, 32 clients and 512 warm-up requests per process. Each also had to return a byte-exact range and 304 revalidation. A gzip request recorded each server's encoding choice separately. Four three-second measurement rounds rotated the server order on an eight-logical-CPU Apple M1 development machine. The Roc executable used the native development libraries for this comparison.

| Server | Median successful requests/s |
| --- | ---: |
| Go FileServer | 46,905 |
| Caddy | 32,232 |
| Roc | 31,501 |
| tower-http ServeDir | 19,703 |

These short development-machine runs establish the size of the gap for this file, configuration and client. Each result includes every repetition, p99 latency, status codes, the loader and toolchain versions. [Raw measurements](../bench/results/macos-static.json) · [Comparison harness](../bench/static/compare.py)

## Storage and live requests

The approval application runs a form submission with JavaScript disabled and delivers an authorized HTML fragment to a separate reader. The browser test checks the actual private file bytes and denies the same download to the reader. A second test drops the submitting client's response after another connection observes the commit. It retries the command, rejects a conflicting reuse of the key, restarts the server and checks the attachment and event cursor again. [Browser test](../tests/browser.cjs) · [Lost-response and restart test](../tests/approvals.py)

The scheduler's 1,000 seeded simulations use the Zig logic called by the network transport. An independent SQLite memory-backed VFS distinguishes volatile and synced writes and exercises 1,000 simulated power cuts. The fixture checks that the committed record and its revision survive or roll back together. The native storage suite also injects write and sync errors into real file operations. [Scheduler](../native/scheduler.zig) · [Disk simulation](../tests/disk_sim.c) · [Storage suite](../tests/storage_e2e.py)

## Certificates and releases

A local Pebble certificate authority issues a certificate over HTTP-01. The test reconnects across key rotation, confirms that a restart reuses the saved identity, and observes automatic renewal. Public certificate authorities and DNS are operator deployment choices. [Certificate exercise](../tests/acme.py)

Static Linux executables run inside native Alpine environments on both CPU architectures. For the baseline build a separate full-system Linux VM masks advanced x86 instructions and executes 120 HTTP checks followed by graceful SIGTERM. [Static qualification](https://github.com/tzekid/roc-web-framework/actions/runs/46557317192) · [Baseline guest](../tests/baseline/main.go)
