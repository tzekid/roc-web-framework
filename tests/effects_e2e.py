#!/usr/bin/env python3
"""End-to-end verification suite for native/effects.c and platform/Effects.roc.

Runs:
  1. Strict C11 + ASan/UBSan native test suite (tests/effects_native_test.c)
     against live local HTTP, HTTPS/TLS (self-signed CA), and TCP servers.
  2. Roc type-check and unit tests (`roc check` + `roc test platform/Effects.roc`).
  3. Real compiled Roc E2E binary (tests/effects_roc_e2e.roc) linked against
     platform/Effects.roc and native/effects.c + libcurl, exercising every
     effect domain end-to-end through Host.perform! -> rf_effect().
"""

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import os
from pathlib import Path
import platform
import shutil
import socket
import socketserver
import ssl
import subprocess
import sys
import tempfile
import threading
import time

ROOT = Path(__file__).resolve().parents[1]


class QuietThreadingHTTPServer(ThreadingHTTPServer):
    daemon_threads = True

    def handle_error(self, request, client_address):
        # Expected when client aborts early on byte cap, timeout, or TLS rejection.
        return


class TestHTTPHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, format, *args):
        return

    def _send(self, code, body=b"", headers=None, head_only=False):
        self.send_response(code)
        if headers:
            for k, v in headers:
                self.send_header(k, v)
        if code != 204:
            self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if not head_only and code != 204 and body:
            try:
                self.wfile.write(body)
            except BrokenPipeError:
                pass

    def do_HEAD(self):
        if self.path == "/hello":
            self._send(200, b"hello-world", [("Content-Type", "text/plain")], head_only=True)
        else:
            self._send(404, b"not-found", head_only=True)

    def do_GET(self):
        if self.path == "/hello":
            self._send(200, b"hello-world", [("Content-Type", "text/plain")])
        elif self.path == "/empty":
            self._send(204, b"")
        elif self.path == "/binary":
            self._send(200, bytes([0x00, 0x01, 0x02, 0xFE, 0xFF]), [("Content-Type", "application/octet-stream")])
        elif self.path.startswith("/redirect/"):
            hops = int(self.path.split("/")[-1])
            target = "/hello" if hops <= 1 else f"/redirect/{hops - 1}"
            self._send(302, b"redirecting", [("Location", target)])
        elif self.path == "/redirect-file":
            self._send(302, b"redirecting", [("Location", "file:///etc/hosts")])
        elif self.path == "/big":
            self._send(200, b"X" * 16384, [("Content-Type", "text/plain")])
        elif self.path == "/many-headers":
            hdrs = [(f"X-Pad-{i}", "A" * 64) for i in range(24)]
            self._send(200, b"ok", hdrs)
        elif self.path == "/slow":
            time.sleep(1.5)
            self._send(200, b"late")
        else:
            self._send(404, b"not-found")

    def do_POST(self):
        n = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(n) if n > 0 else b""
        hdr = self.headers.get("X-Test", "")
        reply = f"hdr={hdr};body=".encode("utf-8") + body
        self._send(200, reply, [("Content-Type", "text/plain; charset=utf-8")])


class TestTCPHandler(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.settimeout(5.0)
        buf = b""
        while True:
            try:
                chunk = self.request.recv(1024)
            except socket.timeout:
                return
            if not chunk:
                return
            buf += chunk
            while b"\n" in buf:
                line, buf = buf.split(b"\n", 1)
                if line.startswith(b"ECHO "):
                    self.request.sendall(line[5:] + b"\n")
                    return
                elif line == b"BIG":
                    self.request.sendall(b"B" * 4096)
                    return
                elif line == b"SLOW":
                    time.sleep(1.5)
                    return
                elif line == b"TWO":
                    # Deliberately send two lines in a single TCP segment to test MSG_PEEK framing.
                    self.request.sendall(b"LINE1\nLINE2\n")
                else:
                    self.request.sendall(b"ERR\n")
                    return


class ThreadingTCPServer(socketserver.ThreadingMixIn, socketserver.TCPServer):
    allow_reuse_address = True
    daemon_threads = True


def generate_self_signed_cert(out_dir: Path):
    ca_cert = out_dir / "ca_cert.pem"
    ca_key = out_dir / "ca_key.pem"
    srv_cert = out_dir / "server_cert.pem"
    srv_key = out_dir / "server_key.pem"
    srv_csr = out_dir / "server.csr"
    ca_cfg = out_dir / "ca.cnf"
    srv_cfg = out_dir / "srv.cnf"

    ca_cfg.write_text(
        "[req]\n"
        "distinguished_name=dn\n"
        "x509_extensions=v3_ca\n"
        "prompt=no\n"
        "[dn]\n"
        "CN=Roc Effects Ephemeral Test CA\n"
        "[v3_ca]\n"
        "basicConstraints=critical,CA:TRUE,pathlen:0\n"
        "keyUsage=critical,keyCertSign,cRLSign\n"
        "subjectKeyIdentifier=hash\n",
        encoding="utf-8",
    )
    srv_cfg.write_text(
        "[req]\n"
        "distinguished_name=dn\n"
        "req_extensions=v3_req\n"
        "prompt=no\n"
        "[dn]\n"
        "CN=127.0.0.1\n"
        "[v3_req]\n"
        "basicConstraints=critical,CA:FALSE\n"
        "keyUsage=critical,digitalSignature,keyEncipherment\n"
        "extendedKeyUsage=serverAuth\n"
        "subjectAltName=IP:127.0.0.1,DNS:localhost\n",
        encoding="utf-8",
    )

    subprocess.run(
        [
            "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
            "-keyout", str(ca_key), "-out", str(ca_cert),
            "-days", "1", "-config", str(ca_cfg),
        ],
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    subprocess.run(
        [
            "openssl", "req", "-new", "-newkey", "rsa:2048", "-nodes",
            "-keyout", str(srv_key), "-out", str(srv_csr),
            "-config", str(srv_cfg),
        ],
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    subprocess.run(
        [
            "openssl", "x509", "-req", "-in", str(srv_csr),
            "-CA", str(ca_cert), "-CAkey", str(ca_key), "-CAcreateserial",
            "-out", str(srv_cert), "-days", "1",
            "-extfile", str(srv_cfg), "-extensions", "v3_req",
        ],
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    return ca_cert, srv_cert, srv_key


def roc_native_target():
    mach = platform.machine().lower()
    sysname = platform.system()
    cpu = {"arm64": "arm64", "aarch64": "arm64", "x86_64": "x64", "amd64": "x64"}[mach]
    if sysname == "Darwin":
        return f"{cpu}mac"
    if sysname == "Linux":
        return f"{cpu}glibc"
    raise RuntimeError(f"Unsupported POSIX test host: {sysname}/{mach}")


def pkg_flags(pkg_name, fallback_libs):
    cflags = []
    ldflags = []
    if shutil.which("pkg-config"):
        cp = subprocess.run(["pkg-config", "--cflags", pkg_name], text=True, capture_output=True)
        if cp.returncode == 0:
            cflags = cp.stdout.split()
        lp = subprocess.run(["pkg-config", "--libs", pkg_name], text=True, capture_output=True)
        if lp.returncode == 0:
            ldflags = lp.stdout.split()
    if not ldflags:
        ldflags = list(fallback_libs)
    if platform.system() == "Darwin":
        rpaths = []
        for tok in ldflags:
            if tok.startswith("-L") and len(tok) > 2:
                rpaths.append(f"-Wl,-rpath,{tok[2:]}")
        if pkg_name == "libcurl" and not rpaths and Path("/usr/local/lib/libcurl.dylib").exists():
            rpaths.append("-Wl,-rpath,/usr/local/lib")
        ldflags = ldflags + rpaths
    return cflags, ldflags


def curl_flags():
    return pkg_flags("libcurl", ["-lcurl"])


def libuv_flags():
    if shutil.which("pkg-config"):
        chk = subprocess.run(["pkg-config", "--exists", "libuv"], capture_output=True)
        if chk.returncode == 0:
            return pkg_flags("libuv", ["-luv"])
    return None, None


def run_compiled_roc_e2e(tmp: Path, env: dict):
    pf_dir = tmp / "pf"
    pf_dir.mkdir()
    (pf_dir / "targets").mkdir()
    shutil.copy2(ROOT / "platform/Host.roc", pf_dir / "Host.roc")
    shutil.copy2(ROOT / "platform/Sse.roc", pf_dir / "Sse.roc")
    shutil.copy2(ROOT / "platform/Effects.roc", pf_dir / "Effects.roc")

    target = roc_native_target()
    (pf_dir / "main.roc").write_text(
        'platform "effects-e2e-test"\n'
        "\trequires {\n"
        "\t\trun! : () => Str,\n"
        "\t}\n"
        "\texposes [Effects, Host]\n"
        "\tpackages {}\n"
        "\tprovides {\n"
        '\t\t"rf_effects_e2e_run": run_for_host!,\n'
        "\t}\n"
        "\thosted {\n"
        '\t\t"rf_roc_equal": Host.secret_matches!,\n'
        '\t\t"rf_roc_file": Host.file!,\n'
        '\t\t"rf_roc_hex": Host.hex!,\n'
        '\t\t"rf_roc_log": Host.log!,\n'
        '\t\t"rf_roc_perform": Host.perform!,\n'
        '\t\t"rf_roc_stream": Host.stream!,\n'
        '\t\t"rf_roc_token": Host.token!,\n'
        '\t\t"rf_roc_unhex": Host.unhex!,\n'
        "\t}\n"
        "\ttargets: {\n"
        '\t\tinputs_dir: "targets/",\n'
        f"\t\t{target}: {{\n"
        "\t\t\tinputs: [app],\n"
        "\t\t\toutput: Archive,\n"
        "\t\t},\n"
        "\t}\n"
        "\n"
        "import Effects\n"
        "import Host\n"
        "\n"
        "run_for_host! : () => Str\n"
        "run_for_host! = || run!()\n",
        encoding="utf-8",
    )

    app_roc = tmp / "effects_roc_e2e.roc"
    shutil.copy2(ROOT / "tests/effects_roc_e2e.roc", app_roc)

    roc_archive = tmp / "libeffects_e2e.a"
    subprocess.run(
        ["roc", "build", "--no-cache", "--opt=speed", f"--target={target}", f"--output={roc_archive}", str(app_roc)],
        check=True,
        cwd=str(tmp),
    )

    shutil.copy2(ROOT / "native/roc_platform_abi.zig", tmp / "roc_platform_abi.zig")
    host_zig = tmp / "e2e_host.zig"
    host_zig.write_text(
        'const std = @import("std");\n'
        'const abi = @import("roc_platform_abi.zig");\n'
        "\n"
        "var env: abi.RocEnv = .{ .allocator = std.heap.smp_allocator, .roc_io = .default() };\n"
        "var host: abi.RocHost = undefined;\n"
        "\n"
        "extern fn free(?*anyopaque) void;\n"
        "extern fn rf_effect([*:0]const u8, [*:0]const u8) ?[*:0]u8;\n"
        "extern fn rf_effects_e2e_run() callconv(.c) abi.RocStr;\n"
        "\n"
        "export fn roc_alloc(size: usize, alignment: usize) callconv(.c) *anyopaque { return host.roc_alloc(&host, size, alignment); }\n"
        "export fn roc_realloc(ptr: *anyopaque, size: usize, alignment: usize) callconv(.c) *anyopaque { return host.roc_realloc(&host, ptr, size, alignment); }\n"
        "export fn roc_dealloc(ptr: *anyopaque, alignment: usize) callconv(.c) void { host.roc_dealloc(&host, ptr, alignment); }\n"
        "export fn roc_crashed(bytes: [*]const u8, len: usize) callconv(.c) void { abi.DefaultHandlers.rocCrashed(&host, bytes, len); }\n"
        "export fn roc_dbg(bytes: [*]const u8, len: usize) callconv(.c) void { abi.DefaultHandlers.rocDbg(&host, bytes, len); }\n"
        "export fn roc_expect_failed(bytes: [*]const u8, len: usize) callconv(.c) void { abi.DefaultHandlers.rocExpectFailed(&host, bytes, len); }\n"
        "\n"
        "export fn rf_roc_log(msg: abi.RocStr) callconv(.c) void { defer msg.decref(&host); }\n"
        "export fn rf_roc_file(path: abi.RocStr) callconv(.c) void { defer path.decref(&host); }\n"
        "export fn rf_roc_stream(src: abi.RocErasedCallable) callconv(.c) void { abi.decrefErasedCallable(src, &host); }\n"
        "export fn rf_roc_token() callconv(.c) abi.RocStr { return abi.RocStr.empty(); }\n"
        "export fn rf_roc_equal(a: abi.RocStr, b: abi.RocStr) callconv(.c) bool { defer a.decref(&host); defer b.decref(&host); return false; }\n"
        "export fn rf_roc_hex(a: abi.RocListWith(u8, false)) callconv(.c) abi.RocStr { defer a.decref(&host); return abi.RocStr.empty(); }\n"
        "export fn rf_roc_unhex(a: abi.RocStr) callconv(.c) abi.RocListWith(u8, false) { defer a.decref(&host); return abi.RocListWith(u8, false).empty(); }\n"
        "\n"
        "fn perform(operation: []const u8, argument: []const u8) !abi.RocStr {\n"
        "    if (std.mem.indexOfScalar(u8, operation, 0) != null or std.mem.indexOfScalar(u8, argument, 0) != null) return error.InvalidArgument;\n"
        "    const allocator = std.heap.c_allocator;\n"
        "    const op = try allocator.dupeSentinel(u8, operation, 0);\n"
        "    defer allocator.free(op);\n"
        "    const json = try allocator.dupeSentinel(u8, argument, 0);\n"
        "    defer allocator.free(json);\n"
        "    const reply = rf_effect(op.ptr, json.ptr) orelse return error.OutOfMemory;\n"
        "    defer free(reply);\n"
        "    return abi.RocStr.fromSlice(std.mem.span(reply), &host);\n"
        "}\n"
        "\n"
        "export fn rf_roc_perform(operation: abi.RocStr, argument: abi.RocStr) callconv(.c) abi.RocStr {\n"
        "    defer operation.decref(&host);\n"
        "    defer argument.decref(&host);\n"
        '    return perform(operation.asSlice(), argument.asSlice()) catch abi.RocStr.fromSlice("{\\"error\\":\\"host_error: failed\\"}", &host);\n'
        "}\n"
        "\n"
        "export fn main() callconv(.c) c_int {\n"
        "    host = abi.makeRocHost(&env);\n"
        "    const res = rf_effects_e2e_run();\n"
        "    defer res.decref(&host);\n"
        '    const slice = res.asSlice();\n'
        '    std.debug.print("{s}\\n", .{slice});\n'
        '    return if (std.mem.startsWith(u8, slice, "PASS:")) 0 else 1;\n'
        "}\n",
        encoding="utf-8",
    )

    c_cflags, c_ldflags = curl_flags()
    effects_obj = tmp / "effects.o"
    subprocess.run(
        ["cc", "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", *c_cflags, "-c", str(ROOT / "native/effects.c"), "-o", str(effects_obj)],
        check=True,
    )

    host_obj = tmp / "e2e_host.o"
    subprocess.run(
        ["zig", "build-obj", str(host_zig), "-lc", f"-femit-bin={host_obj}"],
        check=True,
        cwd=str(tmp),
    )

    roc_bin = tmp / "effects_roc_e2e"
    subprocess.run(
        [
            "cc",
            str(host_obj),
            str(roc_archive),
            str(effects_obj),
            *c_ldflags, "-lpthread",
            "-o", str(roc_bin),
        ],
        check=True,
        cwd=str(tmp),
    )

    # Create subdirectories expected by effects_roc_e2e.roc
    workdir = Path(env["RF_TEST_WORKDIR"])
    for sub in ("roc_root", "roc_stage", "roc_uploads"):
        (workdir / sub).mkdir(exist_ok=True)

    res = subprocess.run([str(roc_bin)], env=env, text=True, capture_output=True)
    if res.stdout:
        print(res.stdout, end="")
    if res.stderr:
        print(res.stderr, end="")
    if res.returncode != 0:
        raise RuntimeError(f"Compiled Roc E2E binary failed with exit code {res.returncode}")


def main():
    with tempfile.TemporaryDirectory(prefix="rf_effects_e2e_") as tmp_s:
        tmp = Path(tmp_s)
        workdir = tmp / "work"
        workdir.mkdir()

        # Start live HTTP server
        http_srv = QuietThreadingHTTPServer(("127.0.0.1", 0), TestHTTPHandler)
        http_port = http_srv.server_address[1]
        threading.Thread(target=http_srv.serve_forever, daemon=True).start()

        # Start live HTTPS server with ephemeral self-signed CA cert
        https_srv = None
        https_url = ""
        ca_bundle = ""
        if shutil.which("openssl"):
            ca_cert, srv_cert, srv_key = generate_self_signed_cert(tmp)
            https_srv = QuietThreadingHTTPServer(("127.0.0.1", 0), TestHTTPHandler)
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.load_cert_chain(certfile=str(srv_cert), keyfile=str(srv_key))
            https_srv.socket = ctx.wrap_socket(https_srv.socket, server_side=True)
            https_port = https_srv.server_address[1]
            threading.Thread(target=https_srv.serve_forever, daemon=True).start()
            https_url = f"https://127.0.0.1:{https_port}"
            ca_bundle = str(ca_cert)

        # Start live TCP server
        tcp_srv = ThreadingTCPServer(("127.0.0.1", 0), TestTCPHandler)
        tcp_port = tcp_srv.server_address[1]
        threading.Thread(target=tcp_srv.serve_forever, daemon=True).start()

        env = {
            **os.environ,
            "RF_TEST_HTTP_URL": f"http://127.0.0.1:{http_port}",
            "RF_TEST_HTTPS_URL": https_url,
            "RF_TEST_CA_BUNDLE": ca_bundle,
            "RF_TEST_TCP_PORT": str(tcp_port),
            "RF_TEST_WORKDIR": str(workdir),
        }

        try:
            print("[1/5] Compiling and running native C E2E + ASan/UBSan suite (POSIX cmd.run)...")
            c_cflags, c_ldflags = curl_flags()
            native_bin = tmp / "effects_native_test"
            subprocess.run(
                [
                    "cc", "-std=c11", "-g", "-O1",
                    "-Wall", "-Wextra", "-Werror", "-Wpedantic", "-Wshadow", "-Wformat=2",
                    "-fsanitize=address,undefined", "-fno-omit-frame-pointer",
                    *c_cflags,
                    str(ROOT / "native/effects.c"),
                    str(ROOT / "tests/effects_native_test.c"),
                    *c_ldflags, "-lpthread",
                    "-o", str(native_bin),
                ],
                check=True,
            )
            subprocess.run([str(native_bin)], env=env, check=True)

            uv_cflags, uv_ldflags = libuv_flags()
            if uv_ldflags is not None:
                print("[2/5] Compiling and running native C E2E + ASan/UBSan suite (libuv cmd.run process/pipe path)...")
                uv_bin = tmp / "effects_native_uv_test"
                uv_work = tmp / "work_uv"
                uv_work.mkdir()
                uv_env = {**env, "RF_TEST_WORKDIR": str(uv_work)}
                subprocess.run(
                    [
                        "cc", "-std=c11", "-g", "-O1",
                        "-Wall", "-Wextra", "-Werror", "-Wpedantic", "-Wshadow", "-Wformat=2",
                        "-fsanitize=address,undefined", "-fno-omit-frame-pointer",
                        "-DRF_EFFECTS_USE_UV_CMD",
                        *c_cflags, *uv_cflags,
                        str(ROOT / "native/effects.c"),
                        str(ROOT / "tests/effects_native_test.c"),
                        *c_ldflags, *uv_ldflags, "-lpthread",
                        "-o", str(uv_bin),
                    ],
                    check=True,
                )
                subprocess.run([str(uv_bin)], env=uv_env, check=True)
            else:
                print("[2/5] Skipping libuv cmd.run live pass (pkg-config libuv not found).")

            print("[3/5] Type-checking platform/Effects.roc...")
            subprocess.run(["roc", "check", str(ROOT / "platform/Effects.roc")], check=True)

            print("[4/5] Running Roc unit tests on platform/Effects.roc...")
            subprocess.run(["roc", "test", str(ROOT / "platform/Effects.roc")], check=True)

            print("[5/5] Building and running compiled Roc E2E binary (Effects.*! -> rf_effect)...")
            run_compiled_roc_e2e(tmp, env)

            print("ALL EFFECTS TESTS PASSED!")
        finally:
            http_srv.shutdown()
            http_srv.server_close()
            if https_srv:
                https_srv.shutdown()
                https_srv.server_close()
            tcp_srv.shutdown()
            tcp_srv.server_close()


if __name__ == "__main__":
    main()
