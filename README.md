# ![zal](docs/assets/zal.svg)

zal is a web framework for [Roc](https://www.roc-lang.org/). Its build turns route definitions and HTML templates into Roc modules. A Zig host runs your handlers, with C libraries for HTTP and SQLite. You deploy one native executable.

[Run your first app](#run-your-first-app) · [Examples](#built-with-zal) · [Slides](docs/zal-slides.pdf) · [Architecture](docs/architecture.md) · [Roadmap](docs/roadmap.md)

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

Clone zal and enter the checkout.

```sh
git clone https://github.com/tzekid/zal.git
cd zal
```

The CLI needs Python 3.12 or later, Roc 0.1.0 and Zig 0.17.1. [Install the pinned compilers](docs/running.md#install-the-compilers) if you need them.

**With a prebuilt SDK.** On Apple Silicon with the Xcode command-line tools, these commands download the v0.1.0 SDK, verify its digest and start the app. For Linux, Intel macOS or Windows, [choose your target](docs/distribution.md#choose-a-target). On Windows, use `python zal` in an x64 Visual Studio Native Tools prompt.

```sh
archive=roc-web-sdk-0.1.0-arm64mac.tar.gz
curl -fL "https://github.com/tzekid/zal/releases/download/v0.1.0/$archive" -o "$archive" &&
  ./zal sdk install "$archive" --sha256 7dbedf62d6e262799e901a285cbb591ad81e28ff0de72a760b73a70e5b5ca7c0 --dest .build/sdk &&
  ./zal new hello --sdk .build/sdk &&
  ./zal run hello/main.roc --sdk .build/sdk
```

Open <http://127.0.0.1:8080/>. The response is `Hello from Roc!`. To keep the executable, run `./zal build hello/main.roc --sdk .build/sdk -o hello-server`.

<details>
<summary>Build the current platform from source</summary>

Use this path for newer platform functions or live reload. Install Git, curl, CMake 3.22 or later, Perl, a C/C++ toolchain and Make (NMake on Windows). From the checkout, run:

```sh
./zal new source-app
./zal run source-app/main.roc
```

The first build downloads and compiles the locked native libraries. For live reload, run `./zal dev source-app/main.roc`.

</details>

The current checkout provides `zal`. The original v0.1.0 CLI was called `web`, and that command still works. [Build with the pinned v0.1.0 CLI](docs/distribution.md#use-the-v010-cli-without-a-git-checkout).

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
