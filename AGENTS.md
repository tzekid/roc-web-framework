# Working in zal

The CLI lives in [tools/cli.py](tools/cli.py). Roc applications import the modules in [platform/](platform/). The Zig host and C libraries live in [native/](native/). Start with [the hello app](examples/hello/main.roc) to see the request and response types in use.

## Before editing an app

1. Read the platform path on the first line of the app's `main.roc`. A path into an installed SDK selects the modules shipped in that SDK. For example, `Url.query_param_from_target` is present on `master` and absent from the v0.1.0 SDK.
2. Edit the template, route specification, schema or SQL query that owns the change. The build regenerates the corresponding Roc modules in the app's `generated/` directory.
3. Run `./zal check path/to/main.roc` with Roc 0.1.0 and Zig 0.17.1. For a specific SDK, pass `--sdk path/to/sdk` to both `check` and `build`. Use `python zal` on Windows.

These commands report the menu example's route order and template contracts. Both print JSON without changing the app.

```sh
./zal routes inspect --spec examples/authoring/routes.json --json
./zal views inspect --src examples/authoring/views --json
```

## Before changing the framework

| Change | Check |
| --- | --- |
| URL parsing | `roc test platform/Url.roc` |
| Route or view generation | `python3 tests/authoring_test.py` |
| SDK packaging or CLI compatibility | `python3 tests/sdk_test.py` |
| Schema or migration | Start the built app with `ROC_WEB_REHEARSE=1` to rehearse startup against a database copy. |
| Native host or app behavior | `./zal verify` |

The [parity ledger](docs/parity.md) maps behaviors to tests. The [runtime guide](docs/running.md#verify-a-change) lists the optional browser and qualification suites. The released SDK archives, manifests and `ROC_WEB_*` environment settings retain their original names.
