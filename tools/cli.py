"""Build and run Roc web applications with zal."""
import argparse
import hashlib
import os
from pathlib import Path
import platform
import shutil
import subprocess
import sys
import tempfile

from tools.build_lock import locked
from tools.project import dependency_path, generate

ROOT = Path(__file__).resolve().parents[1]


def run(argv):
    subprocess.run([str(x) for x in argv], check=True)


def compiler_target(baseline=False):
    cpu = {"arm64": "arm64", "aarch64": "arm64", "x86_64": "x64", "amd64": "x64"}.get(platform.machine().lower())
    os_name = {"Darwin": "mac", "Windows": "win", "Linux": "musl"}.get(platform.system())
    if not cpu or not os_name:
        raise SystemExit(f"Unsupported host: {platform.machine()} {platform.system()}")
    if baseline:
        if cpu!="x64" or os_name!="musl":
            raise SystemExit("--baseline requires x86-64 Linux")
        return "x64v1musl"
    return cpu + os_name


def build(args):
    app = Path(args.app).resolve()
    if not app.is_file():
        raise SystemExit(f"Roc application file does not exist: {app}")
    output = Path(args.output).resolve() if args.output else app.with_suffix(".exe" if os.name == "nt" else "")
    if output == app:
        raise SystemExit("Output would overwrite the Roc application")
    if args.sdk:
        if args.action=="dev" or args.system_libs or args.baseline or args.static or args.passkeys:
            raise SystemExit("SDK builds use the release mode and target in the installed manifest.")
        from tools.sdk import build_app_with_sdk,SdkError
        try:
            build_app_with_sdk(
                app, Path(args.sdk), output,
                require_runnable=args.action == "run",
                prepare_app=lambda: generate(app, ROOT),
            )
        except SdkError as error:
            raise SystemExit(str(error))
        print(output,flush=True)
        return output
    target = compiler_target(args.baseline)
    if args.static and (platform.system()!="Linux" or not list(Path("/lib").glob("ld-musl-*.so.1"))):
        raise SystemExit("--static requires a native musl Linux toolchain")
    generate(app, ROOT)
    output.parent.mkdir(parents=True, exist_ok=True)
    key = hashlib.sha256(os.fsencode(str(app)) + bytes([args.system_libs, args.action == "dev", args.static,args.baseline,args.passkeys])).hexdigest()[:16]
    tmp = ROOT / ".build" / "apps" / f"{target}-{key}"
    tmp.mkdir(parents=True, exist_ok=True)
    with locked(tmp / "build.lock"):
        app_lib = tmp / ("app.lib" if os.name == "nt" else "app.a")
        run(["roc", "build", "--opt=speed", f"--target={target}", f"--output={app_lib}", app])
        if not args.system_libs:
            run([sys.executable, ROOT / "tools/vendor.py"])
        run(["cmake", "-S", ROOT, "-B", tmp, "-DCMAKE_BUILD_TYPE=Release",
             f"-DRF_ENABLE_PASSKEYS={'ON' if args.passkeys else 'OFF'}", f"-DRF_STATIC={'ON' if args.static else 'OFF'}", f"-DRF_BASELINE={'ON' if args.baseline else 'OFF'}", f"-DRF_APP_ARCHIVE={app_lib}", f"-DRF_DEV_HOST={'ON' if args.action=='dev' else 'OFF'}", f"-DRF_SYSTEM_LIBS={'ON' if args.system_libs else 'OFF'}"])
        run(["cmake", "--build", tmp, "--config", "Release", "--target", "roc-web-app", "--parallel", min(8, os.cpu_count() or 1)])
        filename = "roc-web-app.exe" if os.name == "nt" else "roc-web-app"
        product = tmp / filename
        if not product.is_file():
            product = tmp / "Release" / filename
        if args.action=="dev" and os.name=="nt":
            args.import_library=next(tmp.rglob("roc-web-app.lib"))
        with tempfile.NamedTemporaryFile(dir=output.parent, delete=False) as staged:
            staging = Path(staged.name)
        try:
            shutil.copy2(product, staging)
            staging.replace(output)
        finally:
            staging.unlink(missing_ok=True)
    print(output, flush=True)
    return output


def main():
    tools = {
        "db": "generate Roc modules from SQL",
        "views": "compile HTML templates",
        "routes": "generate typed routes",
        "sdk": "install, verify, and use target SDKs",
        "verify": "run framework verification",
    }
    if len(sys.argv) > 1 and sys.argv[1] in tools:
        run([sys.executable, ROOT / "tools" / (sys.argv[1] + ".py"), *sys.argv[2:]])
        return
    parser = argparse.ArgumentParser(description=__doc__)
    subs = parser.add_subparsers(dest="action", required=True)
    for command, description in (("build", "build an executable"), ("run", "build and run an app"), ("dev", "start the development server")):
        sub = subs.add_parser(command, help=description)
        sub.add_argument("app", nargs="?", default="main.roc")
        sub.add_argument("-o", "--output")
        sub.add_argument("--sdk",type=Path,help="link the verified prebuilt host from this installed SDK")
        sub.add_argument("--passkeys",action="store_true",help="link the optional native WebAuthn verifier")
        sub.add_argument("--baseline",action="store_true",help="target the baseline x86-64 Linux instruction set")
        sub.add_argument("--static",action="store_true",help="link a standalone native musl Linux executable")
        sub.add_argument("--system-libs", action="store_true", help="use installed development libraries in place of locked sources")
    sub = subs.add_parser("check", help="generate modules and type-check an app")
    sub.add_argument("app",nargs="?",default="main.roc")
    sub.add_argument("--sdk", type=Path, help="check against the platform in this installed SDK")
    sub = subs.add_parser("new", help="create a Roc app")
    sub.add_argument("directory")
    sub.add_argument("--sdk",type=Path,help="point the new app at an installed SDK platform")
    for command, description in tools.items():
        subs.add_parser(command, help=description)
    subs.add_parser("lsp", help="start the template language server")
    opts = parser.parse_args()
    if opts.action == "check":
        app = Path(opts.app).resolve() if opts.sdk else Path(opts.app)
        if not app.is_file():
            raise SystemExit(f"Roc application file does not exist: {app}")
        replacements = []
        if opts.sdk:
            from tools.sdk import platform_replacement_args, verify_sdk_dir, SdkError
            try:
                verify_sdk_dir(opts.sdk, require_qualified=True)
                replacements = platform_replacement_args(app, opts.sdk)
            except SdkError as error:
                raise SystemExit(str(error))
        generate(app, ROOT)
        run(["roc", "check", *replacements, app])
        return
    if opts.action == "new":
        dest = Path(opts.directory).resolve()
        dest.mkdir(parents=True, exist_ok=True)
        app = dest / "main.roc"
        if app.exists(): raise SystemExit(f"Application already exists: {app}")
        platform_path=(opts.sdk.resolve() if opts.sdk else ROOT)/"platform/main.roc"
        if not platform_path.is_file():raise SystemExit(f"Platform file missing: {platform_path}")
        source = (ROOT / "examples/hello/main.roc").read_text().replace("../../platform/main.roc", dependency_path(platform_path,dest))
        with app.open("x", encoding="utf-8") as file:
            file.write(source)
        print(app)
        return
    if opts.action == "lsp":
        os.execv(sys.executable, [sys.executable, str(ROOT / "tools/lsp.py")])
    exe = build(opts)
    if opts.action == "dev":
        from tools.hot import serve
        sys.exit(serve(ROOT,Path(opts.app).resolve(),exe,compiler_target(opts.baseline),lambda: generate(Path(opts.app),ROOT),getattr(opts,"import_library",exe.with_suffix(".lib"))))
    if opts.action == "run":
        os.execv(exe, [str(exe)])


def cli():
    try:
        main()
    except subprocess.CalledProcessError as e:
        sys.exit(e.returncode)
