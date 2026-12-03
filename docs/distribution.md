# Build with a prebuilt SDK

The SDK supplies the compiled native host and libraries. You need Roc 0.1.0, Zig 0.17.1, Python 3.12 or later and your platform's linker tools.

## Start with the released SDK

On Apple Silicon, install the Xcode command-line tools. Start from a current checkout (`git clone https://github.com/tzekid/zal.git`, then `cd zal`).

```sh
archive=roc-web-sdk-0.1.0-arm64mac.tar.gz
curl -fL "https://github.com/tzekid/zal/releases/download/v0.1.0/$archive" -o "$archive" &&
  ./zal sdk install "$archive" --sha256 7dbedf62d6e262799e901a285cbb591ad81e28ff0de72a760b73a70e5b5ca7c0 --dest .build/sdk &&
  ./zal new my-app --sdk .build/sdk &&
  ./zal run my-app/main.roc --sdk .build/sdk
```

Open <http://127.0.0.1:8080/> for `Hello from Roc!`.

The v0.1.0 SDK includes the Roc platform from that release. Use the source build for later additions such as `Url.query_param_from_target`. To pin the CLI to the same release, follow the [checkout-free recipe](#use-the-v010-cli-without-a-git-checkout).

### Choose a target

| SDK target | Use on | Release qualification |
| --- | --- | --- |
| `arm64mac` | Apple Silicon macOS | Native macOS build and installed-app run |
| `x64mac` | Intel macOS | Native Intel macOS build and installed-app run |
| `x64musl` | x86-64 Linux, static musl | Static linkage and installed-app run |
| `x64v1musl` | Baseline x86-64 Linux, static musl | Installed app and masked-CPU Linux VM |
| `arm64musl` | ARM64 Linux, static musl | Native ARM64 build and installed-app run |
| `x64glibc` | x86-64 Linux, glibc 2.39+ | Native Linux build and installed-app run |
| `arm64glibc` | ARM64 Linux, glibc 2.39+ | Native ARM64 build and installed-app run |
| `x64win` | 64-bit Windows | Native MSVC link and installed-app run |

Download the archive for your machine and its adjacent `.sha256` file from the [release](https://github.com/tzekid/zal/releases/tag/v0.1.0). Save both in the checkout. The installer reads the checksum from the file next to the archive.

For example, on x86-64 Linux, use the baseline static SDK:

```sh
./zal sdk install roc-web-sdk-0.1.0-x64v1musl.tar.gz --dest .build/sdk
./zal new hello --sdk .build/sdk
./zal run hello/main.roc --sdk .build/sdk
```

For Intel macOS, substitute the `x64mac` archive. On Windows, run these commands from an x64 Visual Studio Native Tools prompt:

```bat
python zal sdk install roc-web-sdk-0.1.0-x64win.zip --dest .build/sdk
python zal new hello --sdk .build/sdk
python zal build hello/main.roc --sdk .build/sdk -o hello-server.exe
.\hello-server.exe
```

## Components

- [tools/package_sdk.py](../tools/package_sdk.py): Builds (or reuses) locked native host artifacts (`RF_SYSTEM_LIBS=OFF`, `RF_DEV_HOST=OFF`), qualifies every binary header and static archive member, bundles required notices and `platform/*.roc`, and emits a reproducible per-target archive (`.tar.gz` or `.zip`) plus `.sha256`.
- [tools/sdk.py](../tools/sdk.py): Verifies, installs, inspects, and links Roc applications against an installed SDK using `roc build` and the native target linker. Also provides `verify-install` for isolated clean-install testing.
- [.github/workflows/sdk.yml](../.github/workflows/sdk.yml): Stages per-target SDK archives and SHA-256 checksums as GitHub Actions workflow artifacts (no release publishing).
- [tests/sdk_test.py](../tests/sdk_test.py): End-to-end validation covering native Apple Silicon packaging, isolated clean install without CMake/`pkg-config`, binary qualification, tamper/hygiene refusal, and Windows/musl qualification logic.

---

## Bundle Layout

The following abbreviated layout shows the single top-level directory in each SDK archive `roc-web-sdk-<version>-<target>/`:

```text
roc-web-sdk-<version>-<target>/
  sdk-manifest.json
  platform/
    main.roc
    Db.roc, Effects.roc, Host.roc, Html.roc, Live.roc,
    MultipartFormData.roc, Security.roc, SplitList.roc,
    Sse.roc, Url.roc, Web.roc
  native/
    host/
      roc-host.o                  # roc-host.obj on x64win
    objects/
      acme_listener.c.o ...       # all compiled native/*.c runtime objects
    libs/
      libuv.a                     # exact static link order recorded in sdk-manifest.json
      libllhttp.a
      libnghttp2.a
      librf_sqlite.a
      libcurl.a
      libz.a
      libbrotlienc.a
      libbrotlicommon.a
      libzstd.a
      libssl.a
      libcrypto.a
  notices/
    THIRD_PARTY.md
    vendor-sources.json
    repo/
      basic-webserver.txt
      fourneau.txt
      roc.txt
    vendor/
      brotli/LICENSE
      curl/COPYING
      libuv/LICENSE
      libuv/LICENSE-extra
      llhttp/LICENSE
      nghttp2/COPYING
      openssl/LICENSE.txt
      sqlite/NOTICE.txt
      zlib/LICENSE
      zstd/LICENSE
      zstd/COPYING
```

### Excluded & Forbidden Artifacts

Packagers and installers both enforce strict hygiene and reject any bundle containing:
- Application archives (`app.a`, `app.lib`), shared libraries (`.dylib`, `.so`, `.dll`), executables, debug databases (`.pdb`).
- Temporary/build directories (`.build/`, `.git/`, `CMakeFiles/`, `CMakeCache.txt`, `Makefile`, `__pycache__/`).
- Credentials or secret material (`.env*`, `*.pem`, `*.key`, `id_rsa*`, `.netrc`, `*secret*`, `*credential*`).
- Symlinks, hardlinks, device nodes, or path traversal (`..`, absolute paths).
- Host/private path leaks (`/Users/...`, `/home/...`, `/var/folders/...`, `/tmp/...`, `/opt/homebrew/...`) inside `sdk-manifest.json`.

---

## Target Matrix & Qualification Rules

Every object file (`roc-host`, `native/objects/*`) and **every object member inside every static archive** (`native/libs/*`) is inspected in pure Python:
- Must match the target's exact binary format (`macho64`, `elf64`, or `coff`) and CPU architecture (`arm64` or `x86_64`).
- Must come from a locked static CMake build (`RF_SYSTEM_LIBS=OFF`, `RF_DEV_HOST=OFF`).
- For `x64musl` / `arm64musl`, objects and archive members containing glibc versioned symbol markers (`@GLIBC_`, `@@GLIBC_`, `__isoc99_`, `__isoc23_`) are refused as unqualified.
- Unqualified artifacts, tampered checksums, missing notices, or host/target mismatches fail with exit code `1` and an explicit error message.

---

## CLI Reference

### Use the v0.1.0 CLI without a Git checkout

The v0.1.0 source archive includes the release's `web` command and its route and view generators. In a fresh directory, download the pinned commit and verify the uncompressed tar before extracting it. The SHA-256 matches `git archive --prefix="zal-$cli_rev/" "$cli_rev"`.

```sh
cli_rev=0a42e22202cb426728f8c4f8b3fbc1bcdb11cf05
cli_sha256=1c0bc180b05da96f2f3602d388086a611dc0948fa835c8c9e56d63530aeed097
curl -fL "https://codeload.github.com/tzekid/zal/tar.gz/$cli_rev" -o zal.tar.gz &&
  gzip -dc zal.tar.gz > zal.tar &&
  printf '%s  zal.tar\n' "$cli_sha256" | shasum -a 256 -c - &&
  tar -xf zal.tar
```

On Linux, `sha256sum -c -` can replace `shasum -a 256 -c -`. Save the verified archive alongside the SDK for offline builds.

On Apple Silicon, install Roc 0.1.0, Zig 0.17.1, Python 3.12 or newer and the Xcode command-line tools. Download the [arm64mac SDK archive](https://github.com/tzekid/zal/releases/download/v0.1.0/roc-web-sdk-0.1.0-arm64mac.tar.gz) into the same directory. In the same shell, install it with the pinned SDK digest and build an app.

```sh
web="$PWD/zal-$cli_rev/web"
sdk_sha256=7dbedf62d6e262799e901a285cbb591ad81e28ff0de72a760b73a70e5b5ca7c0
"$web" sdk install roc-web-sdk-0.1.0-arm64mac.tar.gz --sha256 "$sdk_sha256" --dest sdk &&
  "$web" new my-app --sdk sdk &&
  "$web" check my-app/main.roc &&
  "$web" build my-app/main.roc --sdk sdk -o server
```

These v0.1.0 commands build for the host machine. The Linux cross-build and `./zal check --sdk` instructions below use the current source checkout. For a platform helper added after v0.1.0, use an SDK built from a revision that includes it.

### Packaging (`tools/package_sdk.py`)

```bash
# 1. Build locked native artifacts (reusing .build/vendor & .build/tls) and package + clean-install verify:
python3 tools/package_sdk.py package \
  --target arm64mac \
  --out-dir .build/sdk-dist \
  --build \
  --verify

# 2. Reuse an existing locked CMake build directory (RF_SYSTEM_LIBS=OFF, RF_DEV_HOST=OFF):
python3 tools/package_sdk.py package \
  --target arm64mac \
  --out-dir .build/sdk-dist \
  --build-dir .build/sdk-build/arm64mac \
  --verify

# 3. Build from a clean staged Git checkout (used by CI):
python3 tools/package_sdk.py package \
  --target arm64mac \
  --out-dir .build/sdk-dist \
  --git-ref HEAD \
  --verify
```

Outputs:
- `<out-dir>/roc-web-sdk-<version>-<target>.<tar.gz|zip>`
- `<out-dir>/roc-web-sdk-<version>-<target>.<tar.gz|zip>.sha256`

### Installing, Verifying, and Linking (`tools/sdk.py`)

```bash
# Verify an archive or installed SDK directory:
python3 tools/sdk.py verify <archive_or_sdk_dir> [--target arm64mac] [--json]

# Install an archive with checksum & qualification verification:
python3 tools/sdk.py install <archive> --dest <install_dir> [--sha256 <hex>] [--target <target>] [--force] [--json]

# Compile & link a Roc application against an installed SDK using Zig as linker driver (no CMake/pkg-config):
python3 tools/sdk.py build <app/main.roc> --sdk <install_dir> -o <output_exe> [--opt speed|dev|size] [--json]

# Run isolated clean install verification (shadows cmake/pkg-config, compiles fresh Roc app, runs HTTP checks):
python3 tools/sdk.py verify-install <archive_or_sdk_dir> [--json]

# Inspect manifest metadata:
python3 tools/sdk.py inspect <archive_or_sdk_dir> [--json]
```

Exit codes: `0` on success, `1` on qualification/checksum/link/runtime failure, `2` on CLI argument error.

---

## Build a Linux executable from macOS or Linux

With Roc 0.1.0, Zig 0.17.1 and Python installed, a macOS or Linux development machine (Arm64 or x86-64) can build for any of the three Linux musl SDKs. Choose the archive for the deployment CPU. Use `x64v1musl` for baseline x86-64 machines, `x64musl` for the regular x86-64 target, or `arm64musl` for Arm64. The installed manifest selects both the Roc and Zig targets.

```sh
./zal sdk install roc-web-sdk-0.1.0-x64v1musl.tar.gz --dest .build/linux-sdk --target x64v1musl
./zal check my-app/main.roc --sdk .build/linux-sdk
./zal build my-app/main.roc --sdk .build/linux-sdk -o dist/server
```

Both project commands generate the app's routes and views and use the selected SDK's platform. The lower-level `./zal sdk build` command accepts previously generated Roc source.

On a fresh checkout, install the SDK where the app expects it. For example, `../sdk/platform/main.roc` refers to a sibling `sdk/` directory. To check or build against a second SDK, pass its directory with `--sdk`. Roc requires the originally declared local platform file to exist when it replaces that dependency. For a new app, `./zal new my-app --sdk .build/linux-sdk` writes the platform path for you.

Copy `dist/server` to a matching Linux machine. If the app serves files under `/assets/`, copy its public directory and set `ROC_WEB_PUBLIC` to that directory when starting the server. `./zal run --sdk` and `./zal sdk verify-install` require a locally executable target. `./zal dev` uses a development host built from source.

## Root CLI (`./zal`) Integration API

`./zal` uses the stdlib-only Python API in `tools/sdk.py` to build against an installed SDK.

```python
from pathlib import Path
from tools import sdk

# Detect current host target ID ("arm64mac", "x64mac", "x64musl", "arm64musl", "x64win", ...)
target = sdk.host_target()

# Verify & install a downloaded SDK archive
info = sdk.install_sdk(
    archive_path=Path("roc-web-sdk-0.1.0-arm64mac.tar.gz"),
    dest_dir=Path.home() / ".roc-web-sdk" / target,
    expected_sha256=None,  # reads sibling .sha256 automatically when present
    expected_target=target,
    force=False,
)

# Compile & link a Roc app directly against an installed SDK via `roc build` + `zig cc`
# (no CMake, no pkg-config, no C/OpenSSL/SQLite rebuild)
result = sdk.build_app_with_sdk(
    app_path=Path("main.roc"),
    sdk_dir=Path(info["sdk_dir"]),
    output_path=Path("my-app"),
    opt="speed",
)
# Raises sdk.SdkError on any unqualified/mismatched/corrupt SDK or link error.
```

An application built against an installed SDK points its platform header at `<installed_sdk>/platform/main.roc` (or passes `--replace-dep <old_platform> <installed_sdk>/platform/main.roc` if overriding an existing checkout path).


On Windows, run the installer and build commands in an x64 Visual Studio Native Tools prompt with the Windows SDK installed. The linker resolves the Roc and Zig COFF runtime aliases using MSVC semantics. On macOS, install the Xcode command-line tools. The glibc SDKs target Linux distributions with glibc 2.39 or newer. The Linux musl SDKs produce static executables.

Windows SDKs carry the Zig compiler runtime as a separate static archive. Optimized Roc applications can resolve runtime builtins from that archive. Dev-mode Roc archives already provide them. Both modes link against the same host object.
