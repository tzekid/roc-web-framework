# Roadmap

Three proposals came out of building the Origami course against a released SDK. They are ordered by the work they would save on a new app. None requires a change to the Roc request handler.

## 1. Tell the developer which SDK the app will use

Today the platform path is in `main.roc`, the target is in the SDK manifest, and the required compiler versions are in two files. An app using an older SDK can fail to find a function shown in the current docs.

**Proposed:** add a read-only `zal doctor` command. Report the selected platform path, SDK version and target, Roc and Zig versions, and the first mismatch. A person should get a correction they can run. A tool should get the same finding as JSON and a failing exit code. Test it on a fresh machine, a matching installation, and an app pointing at the old platform.

## 2. Build the first app on every release target

The [SDK guide](distribution.md) lists eight targets. Developers still have to match their machine to an archive and check its digest. The SDK supplies the link settings. Start by running each platform's published instructions verbatim in a clean release job. Check that the generated app answers its first HTTP request, then publish the commands and result beside its archive. Keep the existing checksum verification.

## 3. Report app checks in one JSON result

Route and view tools already [print structured results](../AGENTS.md). An editor that checks a whole app must also interpret the compiler's output. Extend the app check with one documented result format for file, location, tool, diagnostic and exit status. Test it with one broken route, one broken template and a Roc type error before committing to the format.
