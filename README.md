# ![zal](docs/assets/zal.svg)

zal is a web framework for [Roc](https://www.roc-lang.org/). Write a handler in Roc and ship one native executable. The Zig host handles HTTP and SQLite. A handler can return plain text, HTML, or an event stream.

[Run your first app](#run-your-first-app) · [Examples](#built-with-zal) · [Architecture](docs/architecture.md) · [Roadmap](docs/roadmap.md)

```roc
respond! = |request, greeting| Ok(
    match (request.method, request.target) {
        ("GET", "/") => Web.text(200, greeting)
        ("POST", "/echo") => Web.bytes(200, "application/octet-stream", request.body)
        _ => Web.text(404, "Not found")
    },
)
```

This is the handler in the [starter app](examples/hello/main.roc). The host passes it the greeting returned by `init!` at startup.

## Run your first app

For a first app, the [prebuilt SDK](docs/distribution.md#start-with-the-released-sdk) skips the native library build. It includes the v0.1.0 platform.

To use the current platform, [install the pinned compilers](docs/running.md#install-the-compilers) (Roc 0.1.0 and Zig 0.17.1). You also need Python 3.12 or later, Git, curl, CMake 3.22 or later, Perl, a C/C++ toolchain and Make (NMake on Windows).

```sh
git clone https://github.com/tzekid/zal.git
cd zal
./zal new hello
./zal run hello/main.roc
```

Open <http://127.0.0.1:8080/>. You should see `Hello from Roc!`. The first source build downloads and compiles the locked native dependencies. On Windows, run `python zal` in an x64 Visual Studio Native Tools prompt in place of `./zal`.

For live reload during source development, run `./zal dev hello/main.roc`. To build the executable for deployment, run `./zal build hello/main.roc -o hello-server`. The current checkout provides the `zal` command. The published v0.1.0 source uses `web`, which also works in this checkout. The [release guide](docs/distribution.md#use-the-v010-cli-without-a-git-checkout) pairs that CLI with its SDK and verifies both downloads.

## Built with zal

**[Origami](https://origami.plosca.ru/lessons/cup/steps/4)** teaches a paper fold one step at a time. Open the cup lesson with JavaScript disabled to read the instructions. Choose Guided 3D to inspect the same fold from the tips or the hinge. The course keeps its geometry in the browser and its routes and page responses in [Roc](https://github.com/tzekid/origami/blob/5b7e4ec7428673816c38963709f62c27aa3d49cc/roc/app/main.roc).

**[Approval queue](examples/approvals/main.roc)** accepts a form and a private attachment, then commits the change and its revision to SQLite. A reader who disconnects can resume the event stream from that revision. [Run the example](docs/running.md#run-the-approval-queue).

## Find your way around

| I want to… | Start here |
| --- | --- |
| Render a template or link to a typed route | [Authoring guide](docs/authoring.md) · [Menu app](examples/authoring/main.roc) |
| Define a schema or check a SQL query | [Storage](docs/storage.md) · [Queries](docs/queries.md) |
| Stream an upload or run a background job | [Uploads](docs/upload.md) · [Jobs](docs/jobs.md) |
| Configure the server, sessions, or passkeys | [Runtime settings](docs/running.md) · [Effects](docs/effects.md) · [Passkeys](docs/passkeys.md) |
| Build for another machine | [SDKs and target matrix](docs/distribution.md) |
| Check a change or inspect a project as JSON | [Working in this repository](AGENTS.md) |

Open the [illustrated architecture tour](docs/architecture.md#open-the-slides) offline or read the [request walkthrough](docs/architecture.md) on GitHub. The [qualification report](docs/qualification.md) records the hardware and workloads. The [durability study](docs/durable-latency.md) includes runs that missed their latency targets.

The name comes from Zalmoxis. zal uses the [MIT license](LICENSE). Native dependencies retain their [own licenses](THIRD_PARTY.md).
