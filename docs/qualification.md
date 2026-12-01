# Release evidence

Subsequent matched trials investigate the spread in approval and analytics p99. [FULL durability and subscriber latency](durable-latency.md)

## v0.1.0 release measurements

The implementation at `922a200` completed all eight capacity jobs. One million idle HTTP/1.1 connections used 1.50 GiB of server RSS at peak and 16.0 MiB after disconnect. One million parked HTTP/2 event streams, multiplexed across 10,000 TCP connections, used 1.43 GiB at peak and 8.7 MiB after disconnect. Both returned to 12 descriptors. Separate encrypted runs reached 10,000 HTTP/1.1 connections and 100,000 HTTP/2 event streams. [Capacity run](https://github.com/tzekid/roc-web-framework/actions/runs/46566446233)

The single-CPU approval queue completed 10,000 scheduled requests for each durability mode with zero errors. FULL reached 500.00 successful requests/s and 1.61 ms p99. NORMAL reached 500.00/s and 1.40 ms p99. The four-CPU analytics job committed 9,999.6 logical events/s while all 2,000 subscribers caught up. Interactive command p99 was 156.21 ms and post-commit-to-client p99 was 51.97 ms. Both exceeded the proposed stretch thresholds of 25 ms and 50 ms respectively. The previous qualification reached 9.01 ms and 32.59 ms. The latency targets have not been consistently met on shared hosted runners. [Release workload run](https://github.com/tzekid/roc-web-framework/actions/runs/46566445746) · [Raw receipts and target evaluation](../bench/results/v0.1.0-linux.json)

A repeat of the same release commit on fresh hosted runners also completed with zero approval errors and all 2,000 subscribers caught up. FULL approval p99 was 70.45 ms and NORMAL p99 was 1.38 ms. Analytics interactive p99 was 7.20 ms and delivery p99 was 30.73 ms. The two identical-code runs each missed a different latency goal. Use both when sizing a deployment. [Independent repeat](https://github.com/tzekid/roc-web-framework/actions/runs/46567550710)

On Apple Silicon, all 35 build and end-to-end operations in `web verify --qualification --browsers --reload` with a local Pebble server completed successfully. These include real first-chunk processing, canceled transaction rollback, protected downloads, two-browser fragment delivery, virtual-authenticator WebAuthn, migration rehearsal, generation retirement and certificate renewal. The native source, installed SDK and Alpine workflows exercise different build paths. [Native source builds](https://github.com/tzekid/roc-web-framework/actions/runs/46566370630) · [Installed SDKs](https://github.com/tzekid/roc-web-framework/actions/runs/46566397933) · [Static Alpine and baseline VM](https://github.com/tzekid/roc-web-framework/actions/runs/46566370578)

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

## Encrypted connections and active applications

The next qualification added TLS and measured the kernel and load generator separately from server RSS. TLS negotiated HTTP/1.1 on 10,000 TCP connections and HTTP/2 on 1,000 TCP connections carrying 100,000 parked streams. Server peak RSS was 284.9 MiB and 192.1 MiB respectively. Both cases exercised close, reconnect and graceful shutdown. In the same ladder, one million cleartext HTTP/2 streams reached the hold on the first attempt. The one-million H1 case timed out opening a health probe on one runner and passed on a new runner. [Detailed measurements](../bench/results/linux-capacity-qualification.json)

With one logical CPU available to the approval server, `FULL` SQLite durability delivered 499.99 requests/s and 1.60 ms p99 in the 20-second run. The separate analytics workload used four logical CPUs. Its 2,000 readers caught up while almost 10,000 logical events/s were committed. For the earlier failure, delivery timing and full configuration, see [workload results](workloads.md).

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

The scheduler's 1,000 seeded simulations use the Zig logic called by the network transport. An independent SQLite memory-backed VFS distinguishes volatile and synced writes and exercises 1,000 simulated power cuts. The fixture checks that the committed record and its revision survive or roll back together. Another 500 seeds couple the shipping scheduler to the real storage adapter over that VFS. They cover 1,000 power cuts, lost-response retries, stale leases, admission and revision wake-ups. The native storage suite also injects write and sync errors into real file operations. [Scheduler](../native/scheduler.zig) · [Disk simulation](../tests/disk_sim.c) · [Storage suite](../tests/storage_e2e.py)

## Certificates and releases

A local Pebble certificate authority issues a certificate over HTTP-01. The test reconnects across key rotation, confirms that a restart reuses the saved identity, and observes automatic renewal. Public certificate authorities and DNS are operator deployment choices. [Certificate exercise](../tests/acme.py)

Static Linux executables run inside native Alpine environments on both CPU architectures. For the baseline build a separate full-system Linux VM masks advanced x86 instructions and executes 120 HTTP checks followed by graceful SIGTERM. [Static qualification](https://github.com/tzekid/roc-web-framework/actions/runs/46557317192) · [Baseline guest](../tests/baseline/main.go)
