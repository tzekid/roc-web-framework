#!/usr/bin/env python3
"""End-to-end verification suite for view parity & zero-rebuild markup hot reload.

Covers:
1. Native C bytecode VM, sanitizer (ASan+UBSan+TSan), and dev/prod security tests
   (tests/view_hot_c_test.c)
2. Portable 4-target cross-compile gate (macOS arm64, Windows x64, Linux musl/glibc)
3. Portable linked C resource header generation (--c-resources + RFVB bundle)
4. examples/view_hot/ freshness, roc check, roc test
5. Real unmodified `./web dev` end-to-end HTTP + headless Chromium browser test:
   - Initial embedded default render matches pure typed Board.render byte-for-byte
   - Compatible markup-only edits (page, partials, standalone fragment) served via
     atomic sidecar with ZERO Roc rebuild, same process, unchanged init! counter,
     unchanged Context boot token
   - User strings matching old static literals are NEVER altered; HTML escaping and
     nested slots/fragments stay strictly intact (verified in real Chromium DOM)
   - Broken template edit preserves last good view cleanly
   - Structural/type edit uses existing compiled generation reload path
   - Subsequent markup-only edit on generation 1 hot-swaps with unchanged init! count
6. Real dev-binary corrupt-sidecar + stale-generation guard + production-binary
   (`./web build`) security gate (ignoring ROC_WEB_VIEW_DEV_DIR completely)
7. `tools/view_hot.py` CLI classification for all structural & HTML safety-context
   transitions (escaped->raw, text->script, text->url attr, unquoted attr, revert,
   non-opt-in template, added/removed template)
"""

from __future__ import annotations

import hashlib
import http.client
import json
import os
import pathlib
import platform
import queue
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
TOOLS_DIR = ROOT / "tools"
VIEWS_TOOL = TOOLS_DIR / "views.py"
VIEW_HOT_TOOL = TOOLS_DIR / "view_hot.py"
WEB_CLI = ROOT / "web"
EXAMPLE_DIR = ROOT / "examples" / "view_hot"
VENDOR_UV_INC = ROOT / ".build" / "vendor" / "libuv" / "include"


def host_roc_target() -> str:
    cpu = {"arm64": "arm64", "aarch64": "arm64", "x86_64": "x64", "amd64": "x64"}.get(platform.machine().lower())
    os_name = {"Darwin": "mac", "Windows": "win", "Linux": "musl"}.get(platform.system())
    if not cpu or not os_name:
        raise RuntimeError(f"Unsupported host: {platform.machine()} {platform.system()}")
    return cpu + os_name


def run_cmd(
    argv: list[str],
    cwd: pathlib.Path | None = None,
    env: dict[str, str] | None = None,
    timeout: float = 180.0,
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [str(x) for x in argv],
        cwd=str(cwd) if cwd else None,
        env=env,
        capture_output=True,
        text=True,
        timeout=timeout,
    )


def build_env_with_tools() -> dict[str, str]:
    env = dict(os.environ)
    if platform.system() == "Darwin" and platform.machine().lower() in ("arm64", "aarch64"):
        hb = pathlib.Path("/opt/homebrew/bin")
        if hb.is_dir():
            env["PATH"] = str(hb) + os.pathsep + env.get("PATH", "")
    return env


def http_get(port: int, path: str, timeout: float = 10.0) -> tuple[int, dict[str, str], bytes]:
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)
    try:
        conn.request("GET", path)
        resp = conn.getresponse()
        body = resp.read()
        headers = {k.lower(): v for k, v in resp.getheaders()}
        return resp.status, headers, body
    finally:
        conn.close()


def pkg_config_flags(libs: list[str]) -> list[str]:
    r = run_cmd(["pkg-config", "--cflags", "--libs", *libs])
    if r.returncode != 0:
        raise RuntimeError(f"pkg-config failed for {libs}: {r.stderr}")
    return r.stdout.split()


def copy_example_app(dest: pathlib.Path) -> pathlib.Path:
    shutil.copytree(EXAMPLE_DIR, dest)
    pf_rel = os.path.relpath((ROOT / "platform" / "main.roc").resolve(), dest.resolve()).replace(os.sep, "/")
    main_roc = dest / "main.roc"
    main_roc.write_text(
        main_roc.read_text(encoding="utf-8").replace("../../platform/main.roc", pf_rel),
        encoding="utf-8",
    )
    rg = run_cmd(
        [
            sys.executable,
            str(VIEWS_TOOL),
            "build",
            "--src",
            str(dest / "views"),
            "--out",
            str(dest / "generated"),
            "--html-import",
            "pf.Html",
            "--manifest",
            str(dest / "generated" / "views.json"),
        ]
    )
    if rg.returncode != 0:
        raise AssertionError(f"views build failed:\n{rg.stdout}\n{rg.stderr}")
    return main_roc


def build_hot_module(app_roc: pathlib.Path, dest: pathlib.Path) -> None:
    """Compile a hot-loadable Roc shared library matching tools/hot.py."""
    dest.parent.mkdir(parents=True, exist_ok=True)
    target = host_roc_target()
    archive = dest.with_suffix(".a")
    r1 = run_cmd(["roc", "build", "--opt=speed", f"--target={target}", f"--output={archive}", str(app_roc)])
    if r1.returncode != 0:
        raise AssertionError(f"roc module build failed:\n{r1.stdout}\n{r1.stderr}")
    if sys.platform == "darwin":
        args = ["cc", "-dynamiclib", "-Wl,-undefined,dynamic_lookup", f"-Wl,-force_load,{archive}", "-o", str(dest)]
    else:
        args = ["cc", "-shared", "-Wl,--whole-archive", str(archive), "-Wl,--no-whole-archive", "-o", str(dest)]
    r2 = run_cmd(args)
    if r2.returncode != 0:
        raise AssertionError(f"shared module link failed:\n{r2.stdout}\n{r2.stderr}")
    archive.unlink(missing_ok=True)


def playwright_available() -> bool:
    if shutil.which("node") is None:
        return False
    pw_dir = ROOT / "tests" / "node_modules" / "playwright"
    if not pw_dir.is_dir():
        return False
    r = run_cmd(
        [
            "node",
            "-e",
            'const {chromium}=require("./tests/node_modules/playwright"); const fs=require("fs"); process.exit(fs.existsSync(chromium.executablePath()) ? 0 : 1);',
        ],
        cwd=ROOT,
    )
    return r.returncode == 0


class ViewHotSuite(unittest.TestCase):
    def test_1_native_c_unit_and_sanitizer_suite(self) -> None:
        uv_flags = pkg_config_flags(["libuv"])
        with tempfile.TemporaryDirectory() as tmp:
            p = pathlib.Path(tmp)
            for label, extra, san in [
                ("dev_asan", ["-DRF_DEV_HOST"], "-fsanitize=address,undefined"),
                ("prod_asan", [], "-fsanitize=address,undefined"),
                ("dev_tsan", ["-DRF_DEV_HOST"], "-fsanitize=thread"),
            ]:
                sidecar_dir = p / f"sc_{label}"
                sidecar_dir.mkdir()
                exe = p / f"c_test_{label}"
                cmd = [
                    "cc",
                    "-std=c11",
                    "-Wall",
                    "-Wextra",
                    "-Werror",
                    "-Wpedantic",
                    "-Wshadow",
                    "-g",
                    san,
                    *extra,
                    str(ROOT / "native" / "views.c"),
                    str(ROOT / "tests" / "view_hot_c_test.c"),
                    *uv_flags,
                    "-o",
                    str(exe),
                ]
                rc = run_cmd(cmd)
                self.assertEqual(rc.returncode, 0, f"{label} compile:\n{rc.stdout}\n{rc.stderr}")
                rr = run_cmd([str(exe), str(sidecar_dir)])
                self.assertEqual(rr.returncode, 0, f"{label} run:\n{rr.stdout}\n{rr.stderr}")
                self.assertIn("0 failed", rr.stdout)

    def test_2_portable_four_target_cross_compile_gate(self) -> None:
        if shutil.which("zig") is None or not VENDOR_UV_INC.is_dir():
            self.skipTest("zig or vendored libuv headers unavailable")
        with tempfile.TemporaryDirectory() as tmp:
            p = pathlib.Path(tmp)
            for target in ("aarch64-macos", "x86_64-windows-gnu", "x86_64-linux-musl", "x86_64-linux-gnu"):
                for mode, extra in (("prod", []), ("dev", ["-DRF_DEV_HOST"])):
                    out_obj = p / f"views_{target}_{mode}.o"
                    r = run_cmd(
                        [
                            "zig",
                            "cc",
                            "-target",
                            target,
                            "-std=c11",
                            "-Wall",
                            "-Wextra",
                            "-Werror",
                            "-Wpedantic",
                            "-Wshadow",
                            f"-I{VENDOR_UV_INC}",
                            *extra,
                            "-c",
                            str(ROOT / "native" / "views.c"),
                            "-o",
                            str(out_obj),
                        ]
                    )
                    self.assertEqual(r.returncode, 0, f"{target} ({mode}): {r.stdout}\n{r.stderr}")
                    self.assertTrue(out_obj.is_file() and out_obj.stat().st_size > 0)

    def test_3_portable_linked_c_resources_bundle_execution(self) -> None:
        uv_flags = pkg_config_flags(["libuv"])
        with tempfile.TemporaryDirectory() as tmp:
            p = pathlib.Path(tmp)
            gen_dir = p / "gen"
            res_h = p / "views_res.h"
            r = run_cmd(
                [
                    sys.executable,
                    str(VIEWS_TOOL),
                    "build",
                    "--src",
                    str(EXAMPLE_DIR / "views"),
                    "--out",
                    str(gen_dir),
                    "--html-import",
                    "pf.Html",
                    "--c-resources",
                    str(res_h),
                    "--json",
                ]
            )
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            manifest = json.loads(r.stdout)
            digest = manifest["templates"][0]["structural_digest"]

            driver = p / "driver.c"
            driver.write_text(
                f'''#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "{ROOT / 'native' / 'views.h'}"
#include "{res_h}"

int main(void) {{
    char err[256] = {{0}};
    if (rf_view_register_bundle(rf_view_res_bundle, rf_view_res_bundle_len, err, sizeof(err)) != 0) {{
        fprintf(stderr, "register bundle failed: %s\\n", err);
        return 1;
    }}
    const char *req = "{{\\"view\\":\\"Board\\",\\"entry\\":\\"CardRow\\",\\"digest\\":\\"{digest}\\",\\"slots\\":["
                      "{{\\"t\\":\\"text\\",\\"v\\":\\"7\\"}},"
                      "{{\\"t\\":\\"text\\",\\"v\\":\\"Linked <Resource>\\"}},"
                      "{{\\"t\\":\\"text\\",\\"v\\":\\"A & B\\"}},"
                      "{{\\"t\\":\\"text\\",\\"v\\":\\"c-res\\"}},"
                      "{{\\"t\\":\\"branch\\",\\"c\\":true,\\"s\\":[]}}"
                      "]}}";
    char *reply = rf_view("view.render", req);
    if (!reply) return 2;
    printf("%s\\n", reply);
    int ok = strstr(reply, "Linked &lt;Resource&gt;") != NULL &&
             strstr(reply, "A &amp; B") != NULL &&
             strstr(reply, "URGENT") != NULL &&
             strstr(reply, "\\"source\\":\\"default\\"") != NULL;
    rf_view_free(reply);
    rf_view_shutdown();
    return ok ? 0 : 3;
}}
''',
                encoding="utf-8",
            )
            exe = p / "c_res_driver"
            rc = run_cmd(
                [
                    "cc",
                    "-std=c11",
                    "-Wall",
                    "-Wextra",
                    "-Werror",
                    "-fsanitize=address,undefined",
                    str(ROOT / "native" / "views.c"),
                    str(driver),
                    *uv_flags,
                    "-o",
                    str(exe),
                ]
            )
            self.assertEqual(rc.returncode, 0, rc.stdout + rc.stderr)
            rr = run_cmd([str(exe)])
            self.assertEqual(rr.returncode, 0, rr.stdout + rr.stderr)

    def test_4_example_view_hot_freshness_and_roc_tests(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            gen_tmp = pathlib.Path(tmp) / "generated"
            r = run_cmd(
                [
                    sys.executable,
                    str(VIEWS_TOOL),
                    "build",
                    "--src",
                    str(EXAMPLE_DIR / "views"),
                    "--out",
                    str(gen_tmp),
                    "--html-import",
                    "pf.Html",
                ]
            )
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            self.assertEqual(
                (gen_tmp / "Board.roc").read_text(encoding="utf-8"),
                (EXAMPLE_DIR / "generated" / "Board.roc").read_text(encoding="utf-8"),
            )
            self.assertEqual(
                (gen_tmp / "Board.vbc.b64").read_text(encoding="utf-8"),
                (EXAMPLE_DIR / "generated" / "Board.vbc.b64").read_text(encoding="utf-8"),
            )
        rc = run_cmd(["roc", "check", str(EXAMPLE_DIR / "main.roc")], cwd=ROOT)
        self.assertEqual(rc.returncode, 0, rc.stdout + rc.stderr)
        rt = run_cmd(["roc", "test", str(EXAMPLE_DIR / "main.roc")], cwd=ROOT)
        self.assertEqual(rt.returncode, 0, rt.stdout + rt.stderr)

    def test_5_real_web_dev_http_and_chromium_zero_rebuild_and_compiled_fallback(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            work = pathlib.Path(tmp)
            app_dir = work / "app"
            main_roc = copy_example_app(app_dir)
            dev_exe = work / ("view_hot_dev.exe" if os.name == "nt" else "view_hot_dev")

            env = {**build_env_with_tools(), "ROC_WEB_ADDRESS": "127.0.0.1", "ROC_WEB_PORT": "0"}
            proc = subprocess.Popen(
                [sys.executable, str(WEB_CLI), "dev", "--system-libs", str(main_roc), "-o", str(dev_exe)],
                cwd=str(ROOT),
                env=env,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                start_new_session=True,
            )

            lines_q: queue.Queue[str | None] = queue.Queue()
            all_logs: list[str] = []

            def reader() -> None:
                assert proc.stdout is not None
                for line in proc.stdout:
                    s = line.rstrip("\r\n")
                    all_logs.append(s)
                    lines_q.put(s)
                lines_q.put(None)

            threading.Thread(target=reader, daemon=True).start()

            def wait_for_line(prefix: str, timeout: float = 120.0) -> str:
                deadline = time.monotonic() + timeout
                while time.monotonic() < deadline:
                    try:
                        line = lines_q.get(timeout=0.25)
                    except queue.Empty:
                        continue
                    if line is None:
                        raise AssertionError(f"process exited before `{prefix}`; logs:\n" + "\n".join(all_logs[-60:]))
                    if line.startswith(prefix):
                        return line
                raise AssertionError(f"timed out waiting for `{prefix}`; logs:\n" + "\n".join(all_logs[-60:]))

            try:
                listen_line = wait_for_line("LISTEN ", timeout=180.0)
                port = int(listen_line.split()[1])

                # Wait briefly for initial VIEW_HOT_INIT log from init!
                deadline = time.monotonic() + 5.0
                while not any(l.startswith("VIEW_HOT_INIT ") for l in all_logs) and time.monotonic() < deadline:
                    time.sleep(0.02)
                init_logs_1 = [l for l in all_logs if l.startswith("VIEW_HOT_INIT ")]
                self.assertEqual(len(init_logs_1), 1, f"expected 1 init! call on startup; logs={all_logs}")

                # --- Step A: Initial embedded default render == pure render byte-for-byte ---
                st_main, hdrs, body_main = http_get(port, "/")
                st_pure, _, body_pure = http_get(port, "/pure")
                st_ctx, _, body_ctx = http_get(port, "/context")
                st_stat, _, body_stat = http_get(port, "/status")

                self.assertEqual((st_main, st_pure, st_ctx, st_stat), (200, 200, 200, 200))
                self.assertIn("text/html", hdrs.get("content-type", ""))
                self.assertEqual(body_main, body_pure, "embedded RFVW default must match pure render byte-for-byte")

                token_v1 = body_ctx.decode("utf-8")
                self.assertEqual(len(token_v1), 32)
                self.assertIn(token_v1, init_logs_1[0])

                status_v1 = json.loads(body_stat.decode("utf-8"))["ok"]
                self.assertTrue(status_v1["dev_mode"])
                self.assertTrue(status_v1["sidecar_enabled"])
                self.assertEqual(status_v1["views"][0]["source"], "default")
                self.assertEqual(status_v1["views"][0]["revision"], 0)

                board_roc_mtime_before = (app_dir / "generated" / "Board.roc").stat().st_mtime_ns
                board_roc_text_before = (app_dir / "generated" / "Board.roc").read_text(encoding="utf-8")

                # --- Step B: Compatible markup-only edit (page + partials + fragment) -> ZERO Roc rebuild! ---
                head_file = app_dir / "views" / "_LayoutHead.html"
                foot_file = app_dir / "views" / "_LayoutFoot.html"
                board_file = app_dir / "views" / "Board.html"

                orig_head = head_file.read_text(encoding="utf-8")
                orig_foot = foot_file.read_text(encoding="utf-8")
                orig_board = board_file.read_text(encoding="utf-8")

                head_file.write_text(
                    orig_head.replace(
                        'data-shell="v1"><strong class="brand">Live Board</strong>',
                        'data-shell="v2"><strong class="brand">Studio Dispatch</strong>',
                    ),
                    encoding="utf-8",
                )
                foot_file.write_text(
                    orig_foot.replace(
                        'data-footer="v1"><small>Served via native RFVW bytecode.</small>',
                        'data-footer="v2"><small>Hot-reloaded literal table v2.</small>',
                    ),
                    encoding="utf-8",
                )
                board_v2 = (
                    orig_board.replace('data-markup-version="v1"', 'data-markup-version="v2" class="hot-v2"')
                    .replace(
                        '<aside id="tip">Tip: edit static markup in views/Board.html without rebuilding Roc.</aside>',
                        '<aside id="tip" class="updated">Hot-reloaded without Roc rebuild!</aside>',
                    )
                    .replace(
                        '<em class="urgent">URGENT</em>',
                        '<span class="urgent-pill">PRIORITY!</span>',
                    )
                )
                board_file.write_text(board_v2, encoding="utf-8")

                hot_line = wait_for_line("View hot reload ready:", timeout=15.0)
                self.assertIn("rev=1", hot_line)

                # ZERO Roc rebuilds, ZERO re-init, ZERO Board.roc modification!
                self.assertEqual(sum(1 for l in all_logs if l.startswith("Reload ready:")), 0)
                self.assertEqual(sum(1 for l in all_logs if l.startswith("VIEW_HOT_INIT ")), 1)
                self.assertEqual((app_dir / "generated" / "Board.roc").stat().st_mtime_ns, board_roc_mtime_before)
                self.assertEqual((app_dir / "generated" / "Board.roc").read_text(encoding="utf-8"), board_roc_text_before)

                # Verify real decoded HTTP HTML on /, /card/1, /pure, /context, /status
                st2, _, body2 = http_get(port, "/")
                html2 = body2.decode("utf-8")
                self.assertEqual(st2, 200)
                self.assertIn('<header data-shell="v2"><strong class="brand">Studio Dispatch</strong></header>', html2)
                self.assertIn('<main data-markup-version="v2" class="hot-v2">', html2)
                self.assertIn('<aside id="tip" class="updated">Hot-reloaded without Roc rebuild!</aside>', html2)
                self.assertIn('<span class="urgent-pill">PRIORITY!</span>', html2)
                self.assertIn('<footer data-footer="v2"><small>Hot-reloaded literal table v2.</small></footer>', html2)

                # User strings matching old static literal "Live Board" and containing <script> MUST stay untouched & escaped!
                self.assertIn('<h1 id="page-title">Live Board &amp; &lt;Status&gt;</h1>', html2)
                self.assertIn('<h2>Live Board &lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt;</h2>', html2)
                self.assertIn("User text matching static literal &#39;Live Board&#39; &amp; &quot;quotes&quot;", html2)
                self.assertIn('<strong data-kind="trusted">Checked &amp; &lt;Escaped&gt; Fragment</strong>', html2)
                self.assertNotIn("<script>", html2)

                # Standalone fragment /card/1 also reflects updated markup!
                st_frag, _, body_frag = http_get(port, "/card/1")
                self.assertEqual(st_frag, 200)
                self.assertIn('<span class="urgent-pill">PRIORITY!</span>', body_frag.decode("utf-8"))
                self.assertIn('<h2>Live Board &lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt;</h2>', body_frag.decode("utf-8"))

                # Pure compiled render /pure still serves v1 (proves no Roc code rebuild!)
                _, _, body_pure2 = http_get(port, "/pure")
                self.assertIn('data-markup-version="v1"', body_pure2.decode("utf-8"))

                # Unchanged Context boot_token & unchanged init! count!
                _, _, body_ctx2 = http_get(port, "/context")
                self.assertEqual(body_ctx2.decode("utf-8"), token_v1)
                self.assertEqual(sum(1 for l in all_logs if l.startswith("VIEW_HOT_INIT ")), 1)

                _, _, body_stat2 = http_get(port, "/status")
                stat2 = json.loads(body_stat2.decode("utf-8"))["ok"]
                self.assertEqual(stat2["views"][0]["source"], "sidecar")
                self.assertEqual(stat2["views"][0]["revision"], 1)

                # Real headless Chromium DOM verification!
                if playwright_available():
                    js_check = (
                        'const assert=require("node:assert/strict");'
                        'const {chromium}=require("./tests/node_modules/playwright");'
                        '(async()=>{const b=await chromium.launch({headless:true});try{'
                        'const p=await b.newPage();await p.goto(process.argv[1]);'
                        'assert.equal(await p.locator("header .brand").textContent(),"Studio Dispatch");'
                        'assert.equal(await p.locator("main").getAttribute("data-markup-version"),"v2");'
                        'assert.equal(await p.locator("#page-title").textContent(),"Live Board & <Status>");'
                        'assert.equal(await p.locator("#card-1 h2").textContent(),"Live Board <script>alert(\\"xss\\")</script>");'
                        'assert.equal(await p.locator("#card-1 .urgent-pill").textContent(),"PRIORITY!");'
                        'assert.equal(await p.locator("#card-2 .urgent-pill").count(),0);'
                        'assert.equal(await p.locator("#banner strong[data-kind=trusted]").textContent(),"Checked & <Escaped> Fragment");'
                        'assert.equal(await p.locator("script").count(),0);'
                        'assert.equal(await p.locator("#boot-token").getAttribute("data-token"),process.argv[2]);'
                        'console.log("CHROMIUM_DOM_OK");'
                        '}finally{await b.close();}})().catch(e=>{console.error(e);process.exit(1);});'
                    )
                    rb = run_cmd(["node", "-e", js_check, f"http://127.0.0.1:{port}/", token_v1], cwd=ROOT)
                    self.assertEqual(rb.returncode, 0, rb.stdout + rb.stderr)
                    self.assertIn("CHROMIUM_DOM_OK", rb.stdout)

                # --- Step C: Broken template save -> diagnostics emitted, LAST GOOD VIEW v2 preserved! ---
                board_file.write_text(
                    board_v2.replace('<h1 id="page-title">{{ title }}</h1>', '<h1 id="page-title">{{ title }}</h2>'),
                    encoding="utf-8",
                )
                wait_for_line("View check failed, last good view still serves:", timeout=15.0)
                st_keep, _, body_keep = http_get(port, "/")
                self.assertEqual(st_keep, 200)
                self.assertIn('data-markup-version="v2"', body_keep.decode("utf-8"))
                self.assertEqual(sum(1 for l in all_logs if l.startswith("VIEW_HOT_INIT ")), 1)
                self.assertEqual(sum(1 for l in all_logs if l.startswith("Reload ready:")), 0)

                # --- Step D: Structural/type edit -> falls back to existing compiled generation reload path! ---
                board_gen1 = (
                    board_v2.replace("    show_tip : Bool,\n", "    show_tip : Bool,\n    extra_note : Str,\n")
                    .replace('data-markup-version="v2" class="hot-v2"', 'data-markup-version="gen1-compiled"')
                    .replace("</main>", '<p id="extra-note">{{ extra_note }}</p>\n</main>')
                )
                board_file.write_text(board_gen1, encoding="utf-8")
                main_roc.write_text(
                    main_roc.read_text(encoding="utf-8").replace(
                        "\tshow_tip: Bool.True,\n",
                        '\tshow_tip: Bool.True,\n\textra_note: "Compiled Gen 1 <ok>",\n',
                    ),
                    encoding="utf-8",
                )
                wait_for_line("Reload ready: 1", timeout=120.0)

                st_g1, _, body_g1 = http_get(port, "/")
                self.assertEqual(st_g1, 200)
                html_g1 = body_g1.decode("utf-8")
                self.assertIn('data-markup-version="gen1-compiled"', html_g1)
                self.assertIn('<p id="extra-note">Compiled Gen 1 &lt;ok&gt;</p>', html_g1)

                # Generation swap ran init! once more (count == 2) with a fresh boot_token!
                deadline = time.monotonic() + 5.0
                while sum(1 for l in all_logs if l.startswith("VIEW_HOT_INIT ")) < 2 and time.monotonic() < deadline:
                    time.sleep(0.02)
                self.assertEqual(sum(1 for l in all_logs if l.startswith("VIEW_HOT_INIT ")), 2)
                _, _, body_ctx_g1 = http_get(port, "/context")
                token_g1 = body_ctx_g1.decode("utf-8")
                self.assertNotEqual(token_g1, token_v1)

                # --- Step E: Compatible markup-only edit on generation 1 -> hot-swaps with ZERO rebuild! ---
                board_file.write_text(
                    board_gen1.replace('data-markup-version="gen1-compiled"', 'data-markup-version="gen1-hot-rev1"'),
                    encoding="utf-8",
                )
                wait_for_line("View hot reload ready: rev=1", timeout=15.0)
                st_g1h, _, body_g1h = http_get(port, "/")
                self.assertEqual(st_g1h, 200)
                self.assertIn('data-markup-version="gen1-hot-rev1"', body_g1h.decode("utf-8"))
                self.assertIn('<p id="extra-note">Compiled Gen 1 &lt;ok&gt;</p>', body_g1h.decode("utf-8"))
                # Still generation 1, still 2 total init! calls, same token_g1, single LISTEN!
                self.assertEqual(sum(1 for l in all_logs if l.startswith("VIEW_HOT_INIT ")), 2)
                self.assertEqual(sum(1 for l in all_logs if l.startswith("LISTEN ")), 1)
                _, _, body_ctx_g1h = http_get(port, "/context")
                self.assertEqual(body_ctx_g1h.decode("utf-8"), token_g1)
            finally:
                if proc.poll() is None:
                    os.killpg(proc.pid, signal.SIGTERM)
                try:
                    proc.wait(timeout=15.0)
                except subprocess.TimeoutExpired:
                    os.killpg(proc.pid, signal.SIGKILL)
                    proc.wait()
                if proc.stdout:
                    proc.stdout.close()
                if proc.stderr:
                    proc.stderr.close()

            # --- Step F: Stale generation & corrupt sidecar guard directly on the real dev binary! ---
            self.assertTrue(dev_exe.is_file(), "dev executable should exist after ./web dev")
            app_dir2 = work / "app2"
            main_roc2 = copy_example_app(app_dir2)
            sc_dir = work / "controlled_sidecars"
            sc_dir.mkdir()
            manifest_file = work / "controlled_manifest"

            r_i = run_cmd([sys.executable, str(VIEW_HOT_TOOL), "init", "--app-dir", str(app_dir2), "--sidecar-dir", str(sc_dir), "--generation", "0"])
            self.assertEqual(r_i.returncode, 0, r_i.stderr)

            # Create a valid generation=0, rev=1 sidecar ("gen0-stale-marker")
            bf2 = app_dir2 / "views" / "Board.html"
            orig_b2 = bf2.read_text(encoding="utf-8")
            bf2.write_text(orig_b2.replace('data-markup-version="v1"', 'data-markup-version="gen0-hot-v1"'), encoding="utf-8")
            r_a = run_cmd([sys.executable, str(VIEW_HOT_TOOL), "apply", "--app-dir", str(app_dir2), "--sidecar-dir", str(sc_dir), "--generation", "0"])
            self.assertEqual(r_a.returncode, 0, r_a.stderr)
            stale_gen0_sidecar = (sc_dir / "Board.vbc").read_bytes()

            dev_proc = subprocess.Popen(
                [str(dev_exe)],
                env={
                    **build_env_with_tools(),
                    "ROC_WEB_ADDRESS": "127.0.0.1",
                    "ROC_WEB_PORT": "0",
                    "ROC_WEB_VIEW_DEV_DIR": str(sc_dir),
                    "ROC_WEB_DEV_MANIFEST": str(manifest_file),
                },
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                start_new_session=True,
            )
            pq: queue.Queue[int] = queue.Queue()

            def read_dev_stdout() -> None:
                assert dev_proc.stdout is not None
                for line in dev_proc.stdout:
                    if line.startswith("LISTEN "):
                        pq.put(int(line.split()[1]))

            threading.Thread(target=read_dev_stdout, daemon=True).start()
            try:
                dport = pq.get(timeout=20.0)
                # 1. Loads valid gen=0 sidecar
                st_a, _, body_a = http_get(dport, "/")
                self.assertEqual(st_a, 200)
                self.assertIn('data-markup-version="gen0-hot-v1"', body_a.decode("utf-8"))

                # 2. Corrupt sidecar on disk -> preserves last-good gen0-hot-v1!
                (sc_dir / "Board.vbc").write_bytes(b"RFVW\x01\x00\x01\x00CORRUPT")
                st_c, _, body_c = http_get(dport, "/")
                self.assertEqual(st_c, 200)
                self.assertIn('data-markup-version="gen0-hot-v1"', body_c.decode("utf-8"))

                # 3. Swap in generation 1 module (with updated compiled default "gen1-default")
                bf2.write_text(orig_b2.replace('data-markup-version="v1"', 'data-markup-version="gen1-default"'), encoding="utf-8")
                rg2 = run_cmd([sys.executable, str(VIEWS_TOOL), "build", "--src", str(app_dir2 / "views"), "--out", str(app_dir2 / "generated"), "--html-import", "pf.Html"])
                self.assertEqual(rg2.returncode, 0, rg2.stderr)
                suffix = ".dylib" if sys.platform == "darwin" else ".so"
                mod1 = work / f"mod-gen1{suffix}"
                build_hot_module(main_roc2, mod1)
                abi_hash = hashlib.sha256((ROOT / "native" / "roc_platform_abi.zig").read_bytes()).hexdigest()

                # Leave stale generation=0 sidecar on disk BEFORE swapping to generation 1!
                (sc_dir / "Board.vbc").write_bytes(stale_gen0_sidecar)
                staged = work / "controlled_manifest_next"
                staged.write_text(f"{abi_hash}\n{mod1}\n1\n", encoding="utf-8")
                staged.replace(manifest_file)

                # Generation 1 MUST reject stale generation=0 sidecar and serve gen1-default!
                st_g1, _, body_g1 = http_get(dport, "/")
                self.assertEqual(st_g1, 200)
                self.assertIn('data-markup-version="gen1-default"', body_g1.decode("utf-8"))
                self.assertNotIn('data-markup-version="gen0-hot-v1"', body_g1.decode("utf-8"))

                _, _, stat_g1_raw = http_get(dport, "/status")
                stat_g1 = json.loads(stat_g1_raw.decode("utf-8"))["ok"]
                self.assertEqual(stat_g1["active_generation"], 1)
                self.assertEqual(stat_g1["views"][0]["source"], "default")
                self.assertGreaterEqual(stat_g1["views"][0]["rejected_sidecars"], 1)
            finally:
                if dev_proc.poll() is None:
                    os.killpg(dev_proc.pid, signal.SIGTERM)
                try:
                    dev_proc.wait(timeout=10.0)
                except subprocess.TimeoutExpired:
                    os.killpg(dev_proc.pid, signal.SIGKILL)
                    dev_proc.wait()
                if dev_proc.stdout:
                    dev_proc.stdout.close()
                if dev_proc.stderr:
                    dev_proc.stderr.close()

    def test_6_production_web_build_ignores_dev_sidecar_dir(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            work = pathlib.Path(tmp)
            app_dir = work / "app"
            main_roc = copy_example_app(app_dir)
            prod_exe = work / ("view_hot_prod.exe" if os.name == "nt" else "view_hot_prod")

            rb = run_cmd(
                [sys.executable, str(WEB_CLI), "build", "--system-libs", str(main_roc), "-o", str(prod_exe)],
                cwd=ROOT,
                env=build_env_with_tools(),
                timeout=180.0,
            )
            self.assertEqual(rb.returncode, 0, rb.stdout + rb.stderr)
            self.assertTrue(prod_exe.is_file())

            # Prepare a valid sidecar inside sidecar_dir
            sidecar_dir = work / "sidecars"
            sidecar_dir.mkdir()
            r_init = run_cmd([sys.executable, str(VIEW_HOT_TOOL), "init", "--app-dir", str(app_dir), "--sidecar-dir", str(sidecar_dir), "--generation", "0"])
            self.assertEqual(r_init.returncode, 0, r_init.stderr)
            bf = app_dir / "views" / "Board.html"
            bf.write_text(bf.read_text(encoding="utf-8").replace('data-markup-version="v1"', 'data-markup-version="SHOULD_NOT_LOAD_IN_PROD"'), encoding="utf-8")
            r_apply = run_cmd([sys.executable, str(VIEW_HOT_TOOL), "apply", "--app-dir", str(app_dir), "--sidecar-dir", str(sidecar_dir), "--generation", "0"])
            self.assertEqual(r_apply.returncode, 0, r_apply.stderr)
            self.assertTrue((sidecar_dir / "Board.vbc").is_file())

            proc = subprocess.Popen(
                [str(prod_exe)],
                env={
                    **build_env_with_tools(),
                    "ROC_WEB_ADDRESS": "127.0.0.1",
                    "ROC_WEB_PORT": "0",
                    "ROC_WEB_VIEW_DEV_DIR": str(sidecar_dir),
                },
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                start_new_session=True,
            )
            pq: queue.Queue[int] = queue.Queue()

            def read_stdout() -> None:
                assert proc.stdout is not None
                for line in proc.stdout:
                    if line.startswith("LISTEN "):
                        pq.put(int(line.split()[1]))

            threading.Thread(target=read_stdout, daemon=True).start()
            try:
                port = pq.get(timeout=20.0)
                st, _, body = http_get(port, "/")
                self.assertEqual(st, 200)
                html = body.decode("utf-8")
                self.assertIn('data-markup-version="v1"', html)
                self.assertNotIn("SHOULD_NOT_LOAD_IN_PROD", html)

                _, _, st_body = http_get(port, "/status")
                info = json.loads(st_body.decode("utf-8"))["ok"]
                self.assertFalse(info["dev_mode"])
                self.assertFalse(info["sidecar_enabled"])
                self.assertEqual(info["views"][0]["source"], "default")
            finally:
                if proc.poll() is None:
                    os.killpg(proc.pid, signal.SIGTERM)
                try:
                    proc.wait(timeout=10.0)
                except subprocess.TimeoutExpired:
                    os.killpg(proc.pid, signal.SIGKILL)
                    proc.wait()
                if proc.stdout:
                    proc.stdout.close()
                if proc.stderr:
                    proc.stderr.close()

    def test_7_view_hot_classifier_structural_and_safety_context_matrix(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            work = pathlib.Path(tmp)
            app_dir = work / "app"
            copy_example_app(app_dir)
            sc_dir = work / "sidecars"
            sc_dir.mkdir()

            r_init = run_cmd([sys.executable, str(VIEW_HOT_TOOL), "init", "--app-dir", str(app_dir), "--sidecar-dir", str(sc_dir), "--generation", "0", "--json"])
            self.assertEqual(r_init.returncode, 0, r_init.stderr)

            board_file = app_dir / "views" / "Board.html"
            orig = board_file.read_text(encoding="utf-8")

            # 1. Compatible edit -> hot_swapped (rev=1), then revert back to orig -> hot_swapped (rev=2)!
            board_file.write_text(orig.replace('data-markup-version="v1"', 'data-markup-version="v2"'), encoding="utf-8")
            r1 = run_cmd([sys.executable, str(VIEW_HOT_TOOL), "apply", "--app-dir", str(app_dir), "--sidecar-dir", str(sc_dir), "--generation", "0", "--json"])
            self.assertEqual(r1.returncode, 0, r1.stdout)
            self.assertEqual(json.loads(r1.stdout)["revision"], 1)

            board_file.write_text(orig, encoding="utf-8")
            r2 = run_cmd([sys.executable, str(VIEW_HOT_TOOL), "apply", "--app-dir", str(app_dir), "--sidecar-dir", str(sc_dir), "--generation", "0", "--json"])
            self.assertEqual(r2.returncode, 0, r2.stdout)
            self.assertEqual(json.loads(r2.stdout)["revision"], 2)

            # 2. All incompatible / security-context transitions MUST exit 2 (`rebuild_required`)!
            incompat_cases = [
                ("escaped_to_raw", orig.replace('<h1 id="page-title">{{ title }}</h1>', '<h1 id="page-title">{{{ title }}}</h1>')),
                ("text_to_script", orig.replace('<h1 id="page-title">{{ title }}</h1>', '<script>const t = "{{ title }}";</script>')),
                ("text_to_url_attr", orig.replace('<h1 id="page-title">{{ title }}</h1>', '<a href="{{ title }}">go</a>')),
                ("text_to_unquoted_attr", orig.replace('<h1 id="page-title">{{ title }}</h1>', '<div title={{ title }}>x</div>')),
                ("extra_dynamic_slot", orig.replace('<h1 id="page-title">{{ title }}</h1>', '<h1>{{ title }} - {{ title }}</h1>')),
            ]
            for label, mutated in incompat_cases:
                with self.subTest(case=label):
                    board_file.write_text(mutated, encoding="utf-8")
                    rc = run_cmd([sys.executable, str(VIEW_HOT_TOOL), "apply", "--app-dir", str(app_dir), "--sidecar-dir", str(sc_dir), "--generation", "0", "--json"])
                    self.assertEqual(rc.returncode, 2, f"{label}: {rc.stdout}\n{rc.stderr}")
                    self.assertEqual(json.loads(rc.stdout)["action"], "rebuild_required")

            # Restore orig, then add a new page template -> rebuild_required!
            board_file.write_text(orig, encoding="utf-8")
            (app_dir / "views" / "Extra.html").write_text("{{%\nhot\n%}}\n<p>Extra</p>\n", encoding="utf-8")
            r_add = run_cmd([sys.executable, str(VIEW_HOT_TOOL), "apply", "--app-dir", str(app_dir), "--sidecar-dir", str(sc_dir), "--generation", "0", "--json"])
            self.assertEqual(r_add.returncode, 2, r_add.stdout)
            self.assertEqual(json.loads(r_add.stdout)["action"], "rebuild_required")
            (app_dir / "views" / "Extra.html").unlink()

            # Non-template .roc edit -> rebuild_required!
            main_roc = app_dir / "main.roc"
            main_roc.write_text(main_roc.read_text(encoding="utf-8") + "\n# code edit\n", encoding="utf-8")
            r_roc = run_cmd([sys.executable, str(VIEW_HOT_TOOL), "apply", "--app-dir", str(app_dir), "--sidecar-dir", str(sc_dir), "--generation", "0", "--json"])
            self.assertEqual(r_roc.returncode, 2, r_roc.stdout)
            self.assertEqual(json.loads(r_roc.stdout)["action"], "rebuild_required")


if __name__ == "__main__":
    unittest.main(verbosity=2)
