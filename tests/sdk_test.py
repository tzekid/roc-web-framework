#!/usr/bin/env python3
"""End-to-end test suite for prebuilt native host SDK packaging, verification, and linking.

Covers:
1. Real native Apple Silicon (or current host) locked SDK packaging reusing a locked CMake build
   directory (`RF_SYSTEM_LIBS=OFF`, `RF_DEV_HOST=OFF`), archive reproducibility, manifest/notice/
   hygiene audits, and isolated clean install verification using `zig cc` as linker driver with
   `cmake` and `pkg-config` shadowed to fail.
2. Clean Git checkout staging (`stage_git_checkout`) excluding untracked/private files.
3. Qualification & negative security/hygiene tests: refuses `RF_SYSTEM_LIBS=ON`, `RF_DEV_HOST=ON`,
   mismatched architecture, tampered archives/files, unlisted extra files, path traversal, symlinks,
   private path leaks, unqualified manifests, and host/target mismatches.
4. Real Zig-compiled Windows COFF (`x64win`) and Linux musl (`x64musl`, `arm64musl`) binary header
   & static archive qualification plus glibc-in-musl refusal and link command generation.
"""

from __future__ import annotations

import json
import os
import pathlib
import platform
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parent.parent
TOOLS_DIR = ROOT / "tools"
if str(TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(TOOLS_DIR))

import package_sdk as pkg_lib  # noqa: E402
import sdk as sdk_lib  # noqa: E402

SDK_TOOL = TOOLS_DIR / "sdk.py"
PKG_TOOL = TOOLS_DIR / "package_sdk.py"


def run_cmd(argv: list[str], cwd: pathlib.Path | None = None, timeout: float = 300.0) -> subprocess.CompletedProcess[str]:
    return subprocess.run(argv, cwd=str(cwd) if cwd else None, capture_output=True, text=True, timeout=timeout)


def ensure_locked_host_build_dir(target: str) -> pathlib.Path:
    """Return a ready locked CMake build dir for `target`, rebuilding incrementally if native sources changed."""
    work_dir = ROOT / ".build" / "sdk-build" / target
    cache_file = work_dir / "CMakeCache.txt"
    spec = sdk_lib.get_target_spec(target)
    host_obj = work_dir / f"roc-host{spec.obj_ext}"
    if cache_file.is_file() and host_obj.is_file():
        cache = pkg_lib._parse_cmake_cache(cache_file)
        if cache.get("RF_SYSTEM_LIBS", "").upper() == "OFF" and cache.get("RF_DEV_HOST", "OFF").upper() == "OFF":
            host_mtime = host_obj.stat().st_mtime
            native_sources = list((ROOT / "native").rglob("*.zig")) + list((ROOT / "native").glob("*.c")) + list((ROOT / "native").glob("*.h"))
            if all(src.stat().st_mtime <= host_mtime for src in native_sources):
                return work_dir
    pkg_lib.build_locked_cmake_dir(ROOT, work_dir, spec, jobs=min(8, os.cpu_count() or 1))
    return work_dir


class NativeHostSdkEndToEndTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.target = sdk_lib.host_target()
        cls.spec = sdk_lib.get_target_spec(cls.target)
        cls.build_dir = ensure_locked_host_build_dir(cls.target)
        cls._tmp = tempfile.TemporaryDirectory(prefix="rf-sdk-test-dist-")
        cls.dist_dir = pathlib.Path(cls._tmp.name)

        # Package once reusing the existing locked CMake build directory
        r = run_cmd(
            [
                sys.executable,
                str(PKG_TOOL),
                "package",
                "--target",
                cls.target,
                "--out-dir",
                str(cls.dist_dir),
                "--version",
                "0.1.0-test",
                "--build-dir",
                str(cls.build_dir),
                "--json",
            ]
        )
        if r.returncode != 0:
            raise AssertionError(f"Failed to package host SDK: {r.stdout}\n{r.stderr}")
        cls.pkg_info = json.loads(r.stdout)
        cls.archive_path = pathlib.Path(cls.pkg_info["archive"])

    @classmethod
    def tearDownClass(cls) -> None:
        cls._tmp.cleanup()

    def test_reproducible_packaging_and_clean_archive_audit(self) -> None:
        self.assertTrue(self.pkg_info["ok"])
        self.assertTrue(self.archive_path.is_file())
        self.assertTrue(pathlib.Path(self.pkg_info["sha256_file"]).is_file())
        self.assertEqual(self.pkg_info["static_lib_count"], 12 if self.target == "x64win" else 11)
        self.assertGreaterEqual(self.pkg_info["native_object_count"], 10)
        self.assertGreaterEqual(self.pkg_info["notice_count"], 12)

        # Package a second time with same version -> identical archive bytes & SHA-256
        with tempfile.TemporaryDirectory() as tmp2:
            r2 = run_cmd(
                [
                    sys.executable,
                    str(PKG_TOOL),
                    "package",
                    "--target",
                    self.target,
                    "--out-dir",
                    tmp2,
                    "--version",
                    "0.1.0-test",
                    "--build-dir",
                    str(self.build_dir),
                    "--json",
                ]
            )
            self.assertEqual(r2.returncode, 0, r2.stdout + r2.stderr)
            info2 = json.loads(r2.stdout)
            self.assertEqual(info2["archive_sha256"], self.pkg_info["archive_sha256"])

        # Audit archive contents directly: no app.a, no dylibs, no .git/.build, no private paths
        if self.spec.default_archive_format == "tar.gz":
            with tarfile.open(self.archive_path, "r:gz") as tf:
                names = [m.name for m in tf.getmembers()]
                for m in tf.getmembers():
                    self.assertFalse(m.issym() or m.islnk(), f"Unexpected link in archive: {m.name}")
                    self.assertEqual(m.uid, 0)
                    self.assertEqual(m.gid, 0)
            self.assertTrue(any(n.endswith("/sdk-manifest.json") for n in names))
            self.assertTrue(any(n.endswith("/platform/main.roc") for n in names))
            self.assertTrue(any(n.endswith("/native/host/roc-host.o") for n in names))
            self.assertTrue(any(n.endswith("/notices/vendor/sqlite/NOTICE.txt") for n in names))
            self.assertFalse(any("app.a" in n or ".dylib" in n or ".git" in n or ".build" in n for n in names))

        # CLI verify + inspect
        rv = run_cmd([sys.executable, str(SDK_TOOL), "verify", str(self.archive_path), "--target", self.target, "--json"])
        self.assertEqual(rv.returncode, 0, rv.stdout + rv.stderr)
        v_data = json.loads(rv.stdout)
        self.assertTrue(v_data["ok"])
        self.assertTrue(v_data["qualified"])
        self.assertGreater(v_data["static_archive_member_count"], 500)

        ri = run_cmd([sys.executable, str(SDK_TOOL), "inspect", str(self.archive_path), "--json"])
        self.assertEqual(ri.returncode, 0, ri.stdout + ri.stderr)

    def test_isolated_clean_install_zig_link_and_live_http_without_cmake_or_pkgconfig(self) -> None:
        r = run_cmd([sys.executable, str(SDK_TOOL), "verify-install", str(self.archive_path), "--json"])
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        res = json.loads(r.stdout)
        self.assertTrue(res["ok"])
        self.assertEqual(res["target"], self.target)
        self.assertEqual(res["linker"], "MSVC link" if self.target == "x64win" else "zig cc")
        self.assertFalse(res["cmake_used"])
        self.assertFalse(res["pkg_config_used"])
        self.assertEqual(res["http_checks_passed"], ["GET /", "POST /echo", "GET /url", "GET /missing"])
        if self.spec.os_family == "macos":
            self.assertTrue(res["linked_dylibs"])
            for dep in res["linked_dylibs"]:
                self.assertFalse(dep.startswith("/opt/homebrew/"), f"Homebrew dylib leaked: {dep}")
                self.assertFalse(dep.startswith("/usr/local/"), f"/usr/local dylib leaked: {dep}")

    def test_install_and_build_cli_workflow_and_tamper_refusal(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_str:
            tmp = pathlib.Path(tmp_str)
            install_dir = tmp / "my-sdk"

            # Install via CLI (auto-reads sidecar .sha256)
            r_inst = run_cmd(
                [sys.executable, str(SDK_TOOL), "install", str(self.archive_path), "--dest", str(install_dir), "--json"]
            )
            self.assertEqual(r_inst.returncode, 0, r_inst.stdout + r_inst.stderr)
            self.assertTrue((install_dir / "sdk-manifest.json").is_file())

            # Refuses overwriting existing install without --force
            r_dup = run_cmd([sys.executable, str(SDK_TOOL), "install", str(self.archive_path), "--dest", str(install_dir)])
            self.assertEqual(r_dup.returncode, 1)
            self.assertIn("already exists", r_dup.stderr)

            # Refuses bad --sha256
            r_bad_sha = run_cmd(
                [
                    sys.executable,
                    str(SDK_TOOL),
                    "install",
                    str(self.archive_path),
                    "--dest",
                    str(tmp / "bad-sha"),
                    "--sha256",
                    "0" * 64,
                ]
            )
            self.assertEqual(r_bad_sha.returncode, 1)
            self.assertIn("SHA-256 mismatch", r_bad_sha.stderr)

            # Tamper with an installed platform file -> verify & build MUST fail
            html_file = install_dir / "platform" / "Html.roc"
            orig_html = html_file.read_bytes()
            html_file.write_bytes(orig_html + b"\n# tampered\n")
            r_tamp = run_cmd([sys.executable, str(SDK_TOOL), "verify", str(install_dir)])
            self.assertEqual(r_tamp.returncode, 1)
            self.assertIn("Size mismatch", r_tamp.stderr)
            html_file.write_bytes(orig_html)

            # Drop an unlisted extra file -> verify MUST fail
            rogue = install_dir / "native" / "objects" / "rogue.o"
            rogue.write_bytes(b"not allowed")
            r_rogue = run_cmd([sys.executable, str(SDK_TOOL), "verify", str(install_dir)])
            self.assertEqual(r_rogue.returncode, 1)
            self.assertIn("Unlisted extra file", r_rogue.stderr)
            rogue.unlink()

            # Drop forbidden .env file -> verify MUST fail
            secret = install_dir / ".env"
            secret.write_text("TOKEN=secret\n", encoding="utf-8")
            r_env = run_cmd([sys.executable, str(SDK_TOOL), "verify", str(install_dir)])
            self.assertEqual(r_env.returncode, 1)
            self.assertIn("Forbidden file", r_env.stderr)
            secret.unlink()

            # Mark manifest unqualified -> verify MUST fail
            mpath = install_dir / "sdk-manifest.json"
            mdata = json.loads(mpath.read_text(encoding="utf-8"))
            mdata["qualified"] = False
            mpath.write_text(json.dumps(mdata, indent=2) + "\n", encoding="utf-8")
            r_unq = run_cmd([sys.executable, str(SDK_TOOL), "verify", str(install_dir)])
            self.assertEqual(r_unq.returncode, 1)
            self.assertIn("unqualified", r_unq.stderr)

            # Inject private path leak into manifest -> verify MUST fail
            mdata["qualified"] = True
            mdata["sdk_version"] = "/Users/alice/private-build"
            mpath.write_text(json.dumps(mdata, indent=2) + "\n", encoding="utf-8")
            r_leak = run_cmd([sys.executable, str(SDK_TOOL), "verify", str(install_dir)])
            self.assertEqual(r_leak.returncode, 1)
            self.assertIn("Private/host path leak", r_leak.stderr)


class HygieneAndQualificationUnitTests(unittest.TestCase):
    def test_refuses_system_libs_and_dev_host_cmake_build_dirs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_str:
            tmp = pathlib.Path(tmp_str)

            sys_dir = tmp / "sys-build"
            sys_dir.mkdir()
            (sys_dir / "CMakeCache.txt").write_text("RF_SYSTEM_LIBS:BOOL=ON\nRF_DEV_HOST:BOOL=OFF\n", encoding="utf-8")
            with self.assertRaises(sdk_lib.SdkError) as ctx1:
                pkg_lib.package_sdk(
                    target_name=sdk_lib.host_target(),
                    out_dir=tmp / "out",
                    build_dir=sys_dir,
                )
            self.assertIn("RF_SYSTEM_LIBS", str(ctx1.exception))

            dev_dir = tmp / "dev-build"
            dev_dir.mkdir()
            (dev_dir / "CMakeCache.txt").write_text("RF_SYSTEM_LIBS:BOOL=OFF\nRF_DEV_HOST:BOOL=ON\n", encoding="utf-8")
            with self.assertRaises(sdk_lib.SdkError) as ctx2:
                pkg_lib.package_sdk(
                    target_name=sdk_lib.host_target(),
                    out_dir=tmp / "out",
                    build_dir=dev_dir,
                )
            self.assertIn("RF_DEV_HOST", str(ctx2.exception))

    def test_refuses_path_traversal_and_symlinks_in_archives(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_str:
            tmp = pathlib.Path(tmp_str)

            # Archive with `..` traversal
            trav_tar = tmp / "traversal.tar.gz"
            with tarfile.open(trav_tar, "w:gz") as tf:
                ti = tarfile.TarInfo(name="sdk-root/../../escape.txt")
                data = b"boom"
                ti.size = len(data)
                import io

                tf.addfile(ti, io.BytesIO(data))
            with self.assertRaises(sdk_lib.SdkError) as ctx:
                sdk_lib.safe_extract_archive(trav_tar, tmp / "extract1")
            self.assertIn("traversal", str(ctx.exception).lower())

            # Archive with symlink
            sym_tar = tmp / "symlink.tar.gz"
            with tarfile.open(sym_tar, "w:gz") as tf:
                ti = tarfile.TarInfo(name="sdk-root/platform/evil.roc")
                ti.type = tarfile.SYMTYPE
                ti.linkname = "/etc/passwd"
                tf.addfile(ti)
            with self.assertRaises(sdk_lib.SdkError) as ctx2:
                sdk_lib.safe_extract_archive(sym_tar, tmp / "extract2")
            self.assertIn("symlink", str(ctx2.exception).lower())

    def test_git_checkout_staging_excludes_untracked_secrets(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_str:
            tmp = pathlib.Path(tmp_str)
            repo = tmp / "repo"
            repo.mkdir()
            subprocess.run(["git", "init", "-q"], cwd=str(repo), check=True)
            subprocess.run(["git", "config", "user.email", "test@example.com"], cwd=str(repo), check=True)
            subprocess.run(["git", "config", "user.name", "Test"], cwd=str(repo), check=True)
            (repo / "tracked.txt").write_text("ok\n", encoding="utf-8")
            subprocess.run(["git", "add", "tracked.txt"], cwd=str(repo), check=True)
            subprocess.run(["git", "commit", "-q", "-m", "init"], cwd=str(repo), check=True)
            # Untracked secret in dirty workspace must NOT appear in staged git checkout
            (repo / ".env").write_text("SECRET_KEY=topsecret\n", encoding="utf-8")

            staged = pkg_lib.stage_git_checkout(repo, "HEAD", tmp / "staged")
            self.assertTrue((staged / "tracked.txt").is_file())
            self.assertFalse((staged / ".env").exists())

    def test_windows_and_musl_qualification_using_real_zig_compiled_objects_and_archives(self) -> None:
        zig = shutil.which("zig")
        if not zig:
            self.skipTest("zig not installed")

        with tempfile.TemporaryDirectory() as tmp_str:
            tmp = pathlib.Path(tmp_str)
            src_c = tmp / "sample.c"
            src_c.write_text("int rf_sdk_probe(int x) { return x + 1; }\n", encoding="utf-8")

            # 1. Linux x64musl real ELF64 object & ar archive
            x64musl_spec = sdk_lib.get_target_spec("x64musl")
            arm64musl_spec = sdk_lib.get_target_spec("arm64musl")
            x64glibc_spec = sdk_lib.get_target_spec("x64glibc")
            x64win_spec = sdk_lib.get_target_spec("x64win")

            obj_x64musl = tmp / "sample_x64musl.o"
            lib_x64musl = tmp / "libsample_x64musl.a"
            subprocess.run([zig, "cc", "-target", "x86_64-linux-musl", "-c", str(src_c), "-o", str(obj_x64musl)], check=True)
            subprocess.run([zig, "ar", "rcs", str(lib_x64musl), str(obj_x64musl)], check=True)

            sdk_lib.qualify_object_file(obj_x64musl, x64musl_spec)
            self.assertEqual(sdk_lib.qualify_static_archive(lib_x64musl, x64musl_spec), 1)

            # Wrong arch must fail clearly
            with self.assertRaises(sdk_lib.SdkError):
                sdk_lib.qualify_object_file(obj_x64musl, arm64musl_spec)

            # Linux arm64musl real ELF64 object & ar archive
            obj_arm64musl = tmp / "sample_arm64musl.o"
            subprocess.run([zig, "cc", "-target", "aarch64-linux-musl", "-c", str(src_c), "-o", str(obj_arm64musl)], check=True)
            sdk_lib.qualify_object_file(obj_arm64musl, arm64musl_spec)
            with self.assertRaises(sdk_lib.SdkError):
                sdk_lib.qualify_object_file(obj_arm64musl, x64musl_spec)

            # Glibc symbol marker in musl object MUST be refused for x64musl, allowed for x64glibc
            glibc_tainted = tmp / "glibc_tainted.o"
            glibc_tainted.write_bytes(obj_x64musl.read_bytes() + b"\x00foo@@GLIBC_2.34\x00")
            with self.assertRaises(sdk_lib.SdkError) as ctx_musl:
                sdk_lib.qualify_object_file(glibc_tainted, x64musl_spec)
            self.assertIn("glibc", str(ctx_musl.exception).lower())
            sdk_lib.qualify_object_file(glibc_tainted, x64glibc_spec)

            # 2. Windows x64win real COFF .obj & .lib archive compiled by Zig
            obj_x64win = tmp / "sample_x64win.obj"
            lib_x64win = tmp / "sample_x64win.lib"
            subprocess.run([zig, "cc", "-target", "x86_64-windows-msvc", "-c", str(src_c), "-o", str(obj_x64win)], check=True)
            subprocess.run([zig, "ar", "rcs", str(lib_x64win), str(obj_x64win)], check=True)

            sdk_lib.qualify_object_file(obj_x64win, x64win_spec)
            self.assertEqual(sdk_lib.qualify_static_archive(lib_x64win, x64win_spec), 1)
            with self.assertRaises(sdk_lib.SdkError):
                sdk_lib.qualify_object_file(obj_x64win, sdk_lib.get_target_spec("arm64mac"))

            # 3. Verify Zig linker command generation for musl and Windows
            dummy_dir = tmp / "sdk"
            musl_manifest = {
                "target": "x64musl",
                "native": {
                    "host_object": "native/host/roc-host.o",
                    "objects": ["native/objects/transport.c.o"],
                    "static_libs": ["native/libs/libuv.a", "native/libs/libcrypto.a"],
                    "system_link_flags": list(x64musl_spec.system_link_flags),
                },
            }
            musl_cmd = sdk_lib.build_link_command(dummy_dir, musl_manifest, tmp / "app.a", tmp / "app")
            self.assertIn("-target", musl_cmd)
            self.assertIn("x86_64-linux-musl", musl_cmd)
            self.assertIn("-Wl,--start-group", musl_cmd)
            self.assertIn("-Wl,--end-group", musl_cmd)

            win_manifest = {
                "target": "x64win",
                "native": {
                    "host_object": "native/host/roc-host.obj",
                    "objects": ["native/objects/transport.c.obj"],
                    "static_libs": ["native/libs/uv_a.lib", "native/libs/libcrypto.lib"],
                    "system_link_flags": list(x64win_spec.system_link_flags),
                },
            }
            win_cmd = sdk_lib.build_link_command(dummy_dir, win_manifest, tmp / "app.lib", tmp / "app.exe")
            self.assertEqual(win_cmd[0], "link.exe")
            self.assertIn("ws2_32.lib", win_cmd)
            self.assertIn("advapi32.lib", win_cmd)
            self.assertNotIn("-Wl,--start-group", win_cmd)

    def test_refuses_linking_foreign_target_sdk_on_current_host(self) -> None:
        foreign = "x64win" if platform.system() != "Windows" else "arm64mac"
        self.assertFalse(sdk_lib.host_can_execute_target(foreign))


class CliEntrypointTests(unittest.TestCase):
    def test_public_and_legacy_launchers(self) -> None:
        with tempfile.TemporaryDirectory() as name:
            project = pathlib.Path(name)
            for launcher in ("zal", "web"):
                prefix = [sys.executable, str(ROOT / launcher)]
                with self.subTest(launcher=launcher):
                    help_result = run_cmd(prefix + ["--help"], cwd=project)
                    self.assertEqual(help_result.returncode, 0, help_result.stderr)
                    self.assertIn(f"usage: {launcher} ", help_result.stdout)
                    self.assertIn("with zal", help_result.stdout)
                    app = project / launcher
                    new = run_cmd(prefix + ["new", str(app)], cwd=project)
                    self.assertEqual(new.returncode, 0, new.stderr)
                    self.assertTrue((app / "main.roc").is_file())


class MuslConsumerTests(unittest.TestCase):
    def test_foreign_target_refusals(self) -> None:
        app = ROOT / "examples/hello/main.roc"
        with tempfile.TemporaryDirectory() as name:
            tmp = pathlib.Path(name)
            output = tmp / "dist/server"
            for target, runnable, message in (
                ("x64glibc", False, "cannot be linked natively"),
                ("x64musl", True, "Cannot run SDK target"),
            ):
                verified = {"manifest": {"target": target}}
                with self.subTest(target=target), mock.patch.object(
                    sdk_lib, "verify_sdk_dir", return_value=verified
                ), mock.patch.object(sdk_lib, "host_can_execute_target", return_value=False):
                    with self.assertRaisesRegex(sdk_lib.SdkError, message):
                        sdk_lib.build_app_with_sdk(app, tmp, output, require_runnable=runnable, prepare_app=lambda: self.fail("unexpected code generation"))
                    self.assertFalse(output.parent.exists())

    @unittest.skipUnless(os.environ.get("RF_TEST_MUSL_SDK"), "set RF_TEST_MUSL_SDK to an installed Linux musl SDK")
    def test_consumer_cli(self) -> None:
        sdk = pathlib.Path(os.environ["RF_TEST_MUSL_SDK"]).resolve()
        target = json.loads((sdk / "sdk-manifest.json").read_text())["target"]
        self.assertEqual(sdk_lib.get_target_spec(target).libc, "musl")
        with tempfile.TemporaryDirectory(prefix="roc web consumer ") as name:
            tmp = pathlib.Path(name)
            app = tmp / "examples/authoring"
            shutil.copytree(ROOT / "examples/authoring", app, ignore=shutil.ignore_patterns("generated"))
            # A different existing dependency must be replaced for both check and build.
            platform_dir = tmp / "declared#platform"
            platform_dir.mkdir()
            declared = platform_dir / "main.roc"
            declared.write_text("invalid platform source\n")
            web = [sys.executable, str(ROOT / "web")]
            source = app / "main.roc"
            header = source.read_text().replace(
                'pf: platform "../../platform/main.roc"',
                '# example platform "unrelated.roc"\n pf: platform "../../declared#platform/main.roc"',
            )
            source.write_text(header)
            alias = tmp / "linked-entry.roc"
            alias.symlink_to(source)
            entry = str(alias)
            output = tmp / "server"
            for args in (
                ["check", entry, "--sdk", str(sdk)],
                ["build", entry, "--sdk", str(sdk), "-o", str(output)],
                ["sdk", "build", entry, "--sdk", str(sdk), "-o", str(output)],
            ):
                with self.subTest(command=args[0]):
                    result = run_cmd(web + args, cwd=tmp)
                    self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                    if "build" in args:
                        with output.open("rb") as binary:
                            header = binary.read(20)
                        self.assertEqual(header[:6], b"\x7fELF\x02\x01")
                        machine = 183 if target == "arm64musl" else 62
                        self.assertEqual(int.from_bytes(header[18:20], "little"), machine)
                        output.unlink()
            self.assertTrue((app / "generated/Routes.roc").is_file())
            self.assertTrue((app / "generated/Menu.roc").is_file())
            self.assertEqual(declared.read_text(), "invalid platform source\n")
            if not sdk_lib.host_can_execute_target(target):
                shutil.rmtree(app / "generated")
                output.write_bytes(b"existing executable")
                result = run_cmd(web + ["run", entry, "--sdk", str(sdk), "-o", str(output)], cwd=tmp)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("Cannot run SDK target", result.stderr)
                self.assertEqual(output.read_bytes(), b"existing executable")
                self.assertFalse((app / "generated").exists())


if __name__ == "__main__":
    unittest.main(verbosity=2)
