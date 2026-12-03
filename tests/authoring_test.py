#!/usr/bin/env python3
"""End-to-end test suite for the Roc application authoring tools.

Covers:
1. platform/Html.roc (roc check, roc test, opaque type enforcement)
2. tools/views.py (annotated/inferred contracts, escaping, partials, fragments,
   idempotency, stale cleanup, failing templates, diagnostics, atomicity)
3. tools/routes.py (composable groups/mounts, typed params, wildcards, inverse links,
   404/405 + Allow, specificity precedence, conflict detection)
4. examples/authoring/ (fresh generation match, roc check, roc test, native archive
   build, and real compiled native Zig+Roc HTTP server end-to-end verification)
5. tools/dev.py (once + run, external build command, failing template & route diagnostics,
   last-good-service preservation, static markup reload, SSE /_dev/events live reload,
   and contract-preserving template markup reload hook)
"""

from __future__ import annotations

import http.client
import json
import os
import pathlib
import platform
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
TOOLS_DIR = ROOT / "tools"
VIEWS_TOOL = TOOLS_DIR / "views.py"
ROUTES_TOOL = TOOLS_DIR / "routes.py"
DEV_TOOL = TOOLS_DIR / "dev.py"
HTML_ROC = ROOT / "platform" / "Html.roc"
EXAMPLE_DIR = ROOT / "examples" / "authoring"
WEB_CLI = ROOT / "web"


def run_cmd(argv: list[str], cwd: pathlib.Path | None = None, timeout: float = 60.0) -> subprocess.CompletedProcess[str]:
    return subprocess.run(argv, cwd=str(cwd) if cwd else None, capture_output=True, text=True, timeout=timeout)


def free_tcp_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def host_roc_target() -> str | None:
    cpu = {"arm64": "arm64", "aarch64": "arm64", "x86_64": "x64", "amd64": "x64"}.get(platform.machine().lower())
    os_name = {"Darwin": "mac", "Windows": "win", "Linux": "musl"}.get(platform.system())
    if not cpu or not os_name:
        return None
    return cpu + os_name


def http_request(
    host: str,
    port: int,
    method: str,
    path: str,
    body: bytes | None = None,
    timeout: float = 10.0,
) -> tuple[int, dict[str, str], bytes]:
    conn = http.client.HTTPConnection(host, port, timeout=timeout)
    try:
        conn.request(method, path, body=body)
        resp = conn.getresponse()
        data = resp.read()
        headers = {k.lower(): v for k, v in resp.getheaders()}
        return resp.status, headers, data
    finally:
        conn.close()


def wait_for_status(
    host: str,
    port: int,
    predicate,
    timeout: float = 15.0,
) -> dict:
    deadline = time.monotonic() + timeout
    last: dict = {}
    while time.monotonic() < deadline:
        try:
            status, _, data = http_request(host, port, "GET", "/_dev/status", timeout=2.0)
            if status == 200:
                last = json.loads(data.decode("utf-8"))
                if predicate(last):
                    return last
        except OSError:
            pass
        time.sleep(0.05)
    raise AssertionError(f"Timed out waiting for dev status predicate; last status: {json.dumps(last, indent=2)}")


class HtmlPlatformTests(unittest.TestCase):
    def test_html_module_checks_and_passes_roc_tests(self) -> None:
        r_check = run_cmd(["roc", "check", str(HTML_ROC)], cwd=ROOT)
        self.assertEqual(r_check.returncode, 0, r_check.stdout + r_check.stderr)
        r_test = run_cmd(["roc", "test", str(HTML_ROC)], cwd=ROOT)
        self.assertEqual(r_test.returncode, 0, r_test.stdout + r_test.stderr)

    def test_html_type_is_opaque_to_external_modules(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = pathlib.Path(tmp)
            pf_rel = os.path.relpath((ROOT / "platform" / "main.roc").resolve(), p.resolve()).replace(os.sep, "/")
            (p / "main.roc").write_text(
                f'''app [Context, program] {{ pf: platform "{pf_rel}" }}
import pf.Html
import pf.Web

Context : {{}}
program = {{ init!, respond!, shutdown! }}
init! : () => Try(Context, [InitFailed(Str)])
init! = || Ok({{}})
respond! : Web.Request, Context => Try(Web.Response, [RequestFailed(Str)])
respond! = |_req, _ctx| Ok(Html.ok(Html.Html("<script>")))
shutdown! : Context => {{}}
shutdown! = |_ctx| {{}}
''',
                encoding="utf-8",
            )
            r = run_cmd(["roc", "check", str(p / "main.roc")])
            self.assertNotEqual(r.returncode, 0)
            combined = (r.stdout + r.stderr).lower()
            self.assertIn("opaque", combined)


class ViewsToolTests(unittest.TestCase):
    def test_annotated_inferred_partials_fragments_and_roc_execution(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = pathlib.Path(tmp)
            src = p / "views"
            out = p / "generated" / "views"
            src.mkdir()
            out.mkdir(parents=True)
            # Hand-written helper in out dir (must never be removed by stale cleanup)
            (out / "Fmt.roc").write_text(
                'Fmt :: [].{\n\tlabel : U32 -> Str\n\tlabel = |n| "${n.to_str()} units"\n}\n',
                encoding="utf-8",
            )

            (src / "_Price.html").write_text(
                "{{%\nimport Fmt\n%}}<span>{{ Fmt.label(item.qty) }}</span>",
                encoding="utf-8",
            )
            (src / "Order.html").write_text(
                """{{%
import Fmt
Item : { id : U64, name : Str, qty : U32, rush : Bool }
## Order page context.
Ctx : {
    title : Str,
    banner : Html,
    raw_snippet : Str,
    customer : { name : Str },
    items : List(Item),
}
%}}
<!doctype html>
<html>
<head><title>{{ title }}</title></head>
<body>
<h1>{{ title }}</h1>
<p>Customer: {{ customer.name }} ($10 / ${js})</p>
<div>{{ banner }}</div>
<div>{{{ raw_snippet }}}</div>
{{$Summary}}<p>Total lines: {{ items.len().to_str() }}</p>{{/Summary}}
<ul>
{{#items |item|}}
  {{$Line}}<li id="i-{{ item.id.to_str() }}">{{ item.name }}{{?item.rush}} <b>RUSH</b>{{/item.rush}}: {{> _Price}}</li>{{/Line}}
{{/items}}
</ul>
{{^items}}<p>Empty order</p>{{/items}}
{{$Divider}}<hr>{{/Divider}}
</body>
</html>
""",
                encoding="utf-8",
            )
            # Inferred template (no Ctx declaration)
            (src / "Profile.rocstache").write_text(
                """<section>
<h2>{{ user.name }}</h2>
<p>{{ user.bio }}</p>
{{?active}}<span>Active</span>{{/active}}
{{^active}}<span>Inactive</span>{{/active}}
<ul>
{{#tags |tag|}}
  {{$TagItem}}<li>{{ tag }}</li>{{/TagItem}}
{{/tags}}
</ul>
{{^tags}}<p>No tags</p>{{/tags}}
</section>
""",
                encoding="utf-8",
            )
            # Static-only inferred template (empty Ctx : {})
            (src / "StaticPage.html").write_text("<p>Just static HTML</p>\n", encoding="utf-8")

            manifest = p / "manifest.json"
            r = run_cmd(
                [
                    sys.executable,
                    str(VIEWS_TOOL),
                    "build",
                    "--src",
                    str(src),
                    "--out",
                    str(out),
                    "--html-import",
                    "pf.Html",
                    "--manifest",
                    str(manifest),
                    "--json",
                ]
            )
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            payload = json.loads(r.stdout)
            self.assertTrue(payload["ok"])
            self.assertEqual(len(payload["templates"]), 3)
            self.assertEqual(payload["partials"], ["_Price"])
            self.assertEqual(len(payload["written_files"]), 3)
            self.assertTrue(manifest.is_file())

            # Second build must be idempotent (0 written, 3 unchanged)
            r2 = run_cmd(
                [
                    sys.executable,
                    str(VIEWS_TOOL),
                    "build",
                    "--src",
                    str(src),
                    "--out",
                    str(out),
                    "--html-import",
                    "pf.Html",
                    "--json",
                ]
            )
            self.assertEqual(r2.returncode, 0, r2.stdout + r2.stderr)
            payload2 = json.loads(r2.stdout)
            self.assertEqual(payload2["written_files"], [])
            self.assertEqual(len(payload2["unchanged_files"]), 3)
            self.assertEqual(payload["contract_hash"], payload2["contract_hash"])
            self.assertEqual(payload["markup_hash"], payload2["markup_hash"])

            # Verify generated Roc modules compile, test, and build natively against real platform/main.roc
            pf_rel = os.path.relpath((ROOT / "platform" / "main.roc").resolve(), p.resolve()).replace(os.sep, "/")
            (p / "main.roc").write_text(
                f'app [Context, program] {{ pf: platform "{pf_rel}" }}\n'
                + r'''import pf.Html
import pf.Web
import generated/views/Order
import generated/views/Profile
import generated/views/StaticPage

Context : {}
program = { init!, respond!, shutdown! }
init! : () => Try(Context, [InitFailed(Str)])
init! = || Ok({})
respond! : Web.Request, Context => Try(Web.Response, [RequestFailed(Str)])
respond! = |_req, _ctx| Ok(Html.ok(StaticPage.render({})))
shutdown! : Context => {}
shutdown! = |_ctx| {}

order_html = Order.render_str({
	title: "Order <1> & \"A\"",
	banner: Html.element("em", [], [Html.text("Safe <ok>")]),
	raw_snippet: "<i>trusted</i>",
	customer: { name: "Ada 'L'" },
	items: [{ id: 5, name: "Bolt & Nut", qty: 3, rush: Bool.True }],
})

expect Str.contains(order_html, "<h1>Order &lt;1&gt; &amp; &quot;A&quot;</h1>") == Bool.True
expect Str.contains(order_html, "<p>Customer: Ada &#39;L&#39; ($10 / \${js})</p>") == Bool.True
expect Str.contains(order_html, "<div><em>Safe &lt;ok&gt;</em></div>") == Bool.True
expect Str.contains(order_html, "<div><i>trusted</i></div>") == Bool.True
expect Str.contains(order_html, "<p>Total lines: 1</p>") == Bool.True
expect Str.contains(order_html, "<li id=\"i-5\">Bolt &amp; Nut <b>RUSH</b>: <span>3 units</span></li>") == Bool.True
expect Order.Line.fragment_str({ id: 9, name: "<X>", qty: 2, rush: Bool.False, extra: 123 }) == "<li id=\"i-9\">&lt;X&gt;: <span>2 units</span></li>"
expect Order.Summary.fragment_str({ items: [], extra: "ignored" }) == "<p>Total lines: 0</p>"
expect Order.Divider.fragment_str({}) == "<hr>"

profile_html = Profile.render_str({
	user: { name: "Grace <H>", bio: "Compiler & Web" },
	active: Bool.False,
	tags: ["roc", "<zig>"],
})
expect Str.contains(profile_html, "<h2>Grace &lt;H&gt;</h2>") == Bool.True
expect Str.contains(profile_html, "<span>Inactive</span>") == Bool.True
expect Str.contains(profile_html, "<li>&lt;zig&gt;</li>") == Bool.True
expect Profile.TagItem.fragment_str("<tag>") == "<li>&lt;tag&gt;</li>"
expect StaticPage.render_str({}) == "<p>Just static HTML</p>\n"
''',
                encoding="utf-8",
            )
            rt = run_cmd(["roc", "test", str(p / "main.roc")])
            self.assertEqual(rt.returncode, 0, rt.stdout + rt.stderr)
            target = host_roc_target()
            if target:
                archive = p / "views_app.a"
                rb = run_cmd(["roc", "build", "--opt=dev", f"--target={target}", f"--output={archive}", str(p / "main.roc")])
                self.assertEqual(rb.returncode, 0, rb.stdout + rb.stderr)
                self.assertTrue(archive.is_file() and archive.stat().st_size > 0)

            # Remove StaticPage.html -> generated StaticPage.roc removed, hand-written Fmt.roc preserved!
            (src / "StaticPage.html").unlink()
            r3 = run_cmd(
                [
                    sys.executable,
                    str(VIEWS_TOOL),
                    "build",
                    "--src",
                    str(src),
                    "--out",
                    str(out),
                    "--html-import",
                    "pf.Html",
                    "--json",
                ]
            )
            self.assertEqual(r3.returncode, 0, r3.stdout + r3.stderr)
            self.assertFalse((out / "StaticPage.roc").exists())
            self.assertTrue((out / "Fmt.roc").exists())

            # Inspect & check subcommands
            ri = run_cmd([sys.executable, str(VIEWS_TOOL), "inspect", "--src", str(src)])
            self.assertEqual(ri.returncode, 0, ri.stderr)
            self.assertIn("Order (Order.html, annotated)", ri.stdout)
            self.assertIn("Profile (Profile.rocstache, inferred)", ri.stdout)
            rc = run_cmd([sys.executable, str(VIEWS_TOOL), "check", "--src", str(src)])
            self.assertEqual(rc.returncode, 0, rc.stderr)

    def test_failing_templates_emit_precise_diagnostics_and_preserve_existing_outputs(self) -> None:
        cases = [
            (
                "missing_field",
                {"Page.html": "{{%\nCtx : { title : Str }\n%}}\n<h1>{{ missing }}</h1>\n"},
                "Page.html:4:5:",
                "missing",
            ),
            (
                "non_str_path",
                {"Page.html": "{{%\nCtx : { price : U32 }\n%}}\n<p>{{ price }}</p>\n"},
                "Page.html:4:4:",
                "to_str()",
            ),
            (
                "section_without_binder",
                {"Page.html": "<ul>{{#items}}<li>x</li>{{/items}}</ul>\n"},
                "Page.html:1:5:",
                "|item|",
            ),
            (
                "binder_shadows_ctx",
                {"Page.html": "{{%\nCtx : { title : Str, items : List(Str) }\n%}}\n{{#items |title|}}<p>{{ title }}</p>{{/items}}\n"},
                "Page.html:4:1:",
                "shadow",
            ),
            (
                "unclosed_section",
                {"Page.html": "{{#items |i|}}<li>{{ i }}</li>\n"},
                "Page.html:1:1:",
                "never closed",
            ),
            (
                "mismatched_closing_tag",
                {"Page.html": "{{?ok}}<p>hi</p>{{/other}}\n"},
                "Page.html:1:17:",
                "mismatched",
            ),
            (
                "mismatched_html_tag",
                {"Page.html": "<h1>{{ title }}</h2>\n"},
                "Page.html:1:16:",
                "mismatched HTML closing tag",
            ),
            (
                "missing_partial",
                {"Page.html": "<div>{{> _Nope }}</div>\n"},
                "Page.html:1:6:",
                "not found",
            ),
            (
                "cyclic_partial",
                {"_A.html": "{{> _B }}", "_B.html": "{{> _A }}", "Page.html": "<div>{{> _A }}</div>"},
                "cyclic partial include",
                "_A",
            ),
            (
                "partial_error_with_include_chain",
                {
                    "_Bad.html": "<p>{{ unknown_name }}</p>",
                    "Page.html": "{{%\nCtx : { title : Str }\n%}}\n<div>{{> _Bad }}</div>\n",
                },
                "included from Page.html:4:6",
                "unknown_name",
            ),
            (
                "fragment_reads_outer_scope",
                {
                    "Page.html": "{{%\nCtx : { title : Str, items : List({ name : Str }) }\n%}}\n{{#items |item|}}{{$Row}}<li>{{ title }}: {{ item.name }}</li>{{/Row}}{{/items}}\n",
                },
                "cannot read outer name",
                "title",
            ),
            (
                "inferred_type_conflict",
                {"Page.html": "<p>{{ flag }}</p>{{?flag}}<p>yes</p>{{/flag}}\n"},
                "type conflict",
                "flag",
            ),
            (
                "inferred_ambiguous_expression",
                {"Page.html": "<p>{{ price.to_str() }}</p>\n"},
                "cannot infer type",
                "Ctx",
            ),
            (
                "disallowed_pipe_filter",
                {"Page.html": "<p>{{ items | len }}</p>\n"},
                "pipe filters",
                "items | len",
            ),
            (
                "disallowed_dot_and_parent",
                {"Page.html": "<p>{{ ../title }}</p>\n"},
                "outer names remain in scope",
                "../title",
            ),
        ]

        for label, files, must_contain_1, must_contain_2 in cases:
            with self.subTest(case=label):
                with tempfile.TemporaryDirectory() as tmp:
                    p = pathlib.Path(tmp)
                    src = p / "views"
                    out = p / "out"
                    src.mkdir()
                    out.mkdir()
                    # Seed a previously generated valid file to test atomic preservation on error
                    existing_roc = out / "Page.roc"
                    sentinel = "# Generated by tools/views.py from Page.html. DO NOT EDIT.\n# SENTINEL\n"
                    existing_roc.write_text(sentinel, encoding="utf-8")

                    for rel, content in files.items():
                        fp = src / rel
                        fp.parent.mkdir(parents=True, exist_ok=True)
                        fp.write_text(content, encoding="utf-8")

                    r = run_cmd(
                        [sys.executable, str(VIEWS_TOOL), "build", "--src", str(src), "--out", str(out)]
                    )
                    self.assertEqual(r.returncode, 1, f"{label} unexpectedly succeeded: {r.stdout}")
                    self.assertIn(must_contain_1, r.stderr, f"{label} stderr: {r.stderr}")
                    self.assertIn(must_contain_2, r.stderr, f"{label} stderr: {r.stderr}")
                    # Existing generated file MUST NOT have been clobbered!
                    self.assertEqual(existing_roc.read_text(encoding="utf-8"), sentinel)


class RoutesToolTests(unittest.TestCase):
    def test_composable_routes_typed_params_inverse_links_404_405(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = pathlib.Path(tmp)
            (p / "api.routes.json").write_text(
                json.dumps(
                    {
                        "routes": [
                            {"name": "health", "methods": ["GET", "HEAD"], "path": "/health"},
                            {"name": "item_get", "method": "GET", "path": "/items/{id:U16}/{offset:I32}"},
                        ]
                    }
                ),
                encoding="utf-8",
            )
            (p / "routes.json").write_text(
                json.dumps(
                    {
                        "module": "AppRoutes",
                        "routes": [
                            {"name": "root", "method": "GET", "path": "/"},
                            {"name": "dish_new", "method": "GET", "path": "/dishes/new"},
                            {"name": "dish_show", "method": "GET", "path": "/dishes/{id:U64}"},
                            {"name": "dish_save", "method": "PUT", "path": "/dishes/{id:U64}"},
                            {"name": "review", "method": "GET", "path": "/dishes/{id:U64}/reviews/{slug:Str}"},
                            {"name": "flag", "method": "GET", "path": "/flags/{enabled:Bool}"},
                            {"name": "docs_files", "method": "GET", "path": "/files/docs/{*rest}"},
                            {"name": "all_files", "method": "GET", "path": "/files/{*rest}"},
                        ],
                        "groups": [
                            {
                                "prefix": "/v1",
                                "name_prefix": "v1_",
                                "mount": [{"prefix": "/api", "name_prefix": "api_", "file": "api.routes.json"}],
                            }
                        ],
                    }
                ),
                encoding="utf-8",
            )

            out_roc = p / "AppRoutes.roc"
            r = run_cmd(
                [
                    sys.executable,
                    str(ROUTES_TOOL),
                    "build",
                    "--spec",
                    str(p / "routes.json"),
                    "--out",
                    str(out_roc),
                    "--check-roc",
                    "--json",
                ]
            )
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            payload = json.loads(r.stdout)
            self.assertTrue(payload["ok"])
            self.assertEqual(payload["module"], "AppRoutes")

            # Verify runtime matching, specificity, inverse links, percent-coding, 404 & 405
            shutil.copyfile(ROOT / "platform" / "Url.roc", p / "Url.roc")
            (p / "CheckRoutes.roc").write_text(
                r'''import AppRoutes
import Url

expect AppRoutes.match_request("GET", "/") == Matched(Root)
expect AppRoutes.match_request("GET", "/dishes/new") == Matched(DishNew)
expect AppRoutes.match_request("GET", "/dishes/42") == Matched(DishShow({ id: 42 }))
expect AppRoutes.match_request("PUT", "/dishes/42") == Matched(DishSave({ id: 42 }))
expect AppRoutes.match_request("DELETE", "/dishes/42") == MethodNotAllowed({ allowed: ["GET", "PUT"] })
expect AppRoutes.match_request("GET", "/dishes/bad") == NotFound
expect AppRoutes.match_request("GET", "/dishes//42") == NotFound
expect AppRoutes.match_request("GET", "/dishes/7/reviews/a+b%20%26%20caf%C3%A9?x=1#sec") == Matched(Review({ id: 7, slug: "a+b & café" }))
expect AppRoutes.match_request("GET", "/dishes/7/reviews/%ZZ") == NotFound
expect AppRoutes.match_request("GET", "/flags/false") == Matched(Flag({ enabled: Bool.False }))
expect AppRoutes.match_request("GET", "/flags/yes") == NotFound
expect AppRoutes.match_request("GET", "/files/docs/guide/intro.md") == Matched(DocsFiles({ rest: "guide/intro.md" }))
expect AppRoutes.match_request("GET", "/files/other/a%20b.txt") == Matched(AllFiles({ rest: "other/a b.txt" }))
expect AppRoutes.match_request("GET", "/v1/api/health") == Matched(V1ApiHealthGet)
expect AppRoutes.match_request("HEAD", "/v1/api/health") == Matched(V1ApiHealthHead)
expect AppRoutes.match_request("POST", "/v1/api/health") == MethodNotAllowed({ allowed: ["GET", "HEAD"] })
expect AppRoutes.match_request("GET", "/v1/api/items/12/-9") == Matched(V1ApiItemGet({ id: 12, offset: -9 }))

# Round-trip inverse links
r_rev = Review({ id: 7, slug: "fish & chips/100%" })
expect AppRoutes.match_request(AppRoutes.method_of(r_rev), AppRoutes.href(r_rev)) == Matched(r_rev)
r_wc = DocsFiles({ rest: "sub dir/file.txt" })
expect AppRoutes.match_request(AppRoutes.method_of(r_wc), AppRoutes.href(r_wc)) == Matched(r_wc)
expect AppRoutes.dish_show_path({ id: 99, extra: "ok" }) == "/dishes/99"
expect AppRoutes.href_with_query(Root, [{ key: "q", value: "a b&c" }]) == "/?q=a%20b%26c"
expect {
	target = AppRoutes.href_with_query(DishShow({ id: 2 }), [{ key: "return to", value: "/café?q=a+b&n=1#top" }])
	AppRoutes.match_request("GET", target) == Matched(DishShow({ id: 2 })) and
		Url.query_param_from_target(target, "return to") == Ok("/café?q=a+b&n=1#top")
}
expect AppRoutes.allow_header(["GET", "PUT"]) == "GET, PUT"
expect AppRoutes.method_not_allowed_headers(["GET", "PUT"]) == [
	{ name: "allow", value: "GET, PUT" },
	{ name: "content-type", value: "text/plain; charset=utf-8" },
]
''',
                encoding="utf-8",
            )
            rt = run_cmd(["roc", "test", str(p / "CheckRoutes.roc")])
            self.assertEqual(rt.returncode, 0, rt.stdout + rt.stderr)

            # Minimal single-route static spec compiles with zero warnings
            (p / "min.json").write_text(json.dumps({"routes": [{"name": "home", "method": "GET", "path": "/"}]}), encoding="utf-8")
            r_min = run_cmd(
                [sys.executable, str(ROUTES_TOOL), "build", "--spec", str(p / "min.json"), "--out", str(p / "MinRoutes.roc"), "--module", "MinRoutes", "--check-roc"]
            )
            self.assertEqual(r_min.returncode, 0, r_min.stdout + r_min.stderr)

    def test_route_conflict_detection_and_invalid_specs(self) -> None:
        conflict_cases = [
            (
                "exact_duplicate",
                [
                    {"name": "a", "method": "GET", "path": "/menu"},
                    {"name": "b", "method": "GET", "path": "/menu"},
                ],
                "route conflict",
                "/menu",
            ),
            (
                "duplicate_name",
                [
                    {"name": "dup", "method": "GET", "path": "/a"},
                    {"name": "dup", "method": "POST", "path": "/b"},
                ],
                "duplicate route name",
                "dup",
            ),
            (
                "param_u64_vs_str",
                [
                    {"name": "by_id", "method": "GET", "path": "/dishes/{id:U64}"},
                    {"name": "by_slug", "method": "GET", "path": "/dishes/{slug:Str}"},
                ],
                "route conflict",
                "/dishes/1",
            ),
            (
                "param_u64_vs_i64",
                [
                    {"name": "by_u", "method": "GET", "path": "/items/{id:U64}"},
                    {"name": "by_i", "method": "GET", "path": "/items/{id:I64}"},
                ],
                "route conflict",
                "/items/1",
            ),
            (
                "cross_segment_ambiguity",
                [
                    {"name": "user_profile", "method": "GET", "path": "/users/{id:U64}/profile"},
                    {"name": "user_tab", "method": "GET", "path": "/users/42/{tab:Str}"},
                ],
                "route conflict",
                "/users/42/profile",
            ),
            (
                "duplicate_wildcard",
                [
                    {"name": "f1", "method": "GET", "path": "/files/{*a}"},
                    {"name": "f2", "method": "GET", "path": "/files/{*b}"},
                ],
                "route conflict",
                "/files/rest",
            ),
            (
                "wildcard_not_last",
                [{"name": "bad", "method": "GET", "path": "/files/{*a}/tail"}],
                "must be the final segment",
                "{*a}",
            ),
            (
                "unsupported_param_type",
                [{"name": "bad", "method": "GET", "path": "/items/{x:Float}"}],
                "unsupported parameter type",
                "Float",
            ),
            (
                "trailing_slash",
                [{"name": "bad", "method": "GET", "path": "/menu/"}],
                "trailing `/`",
                "/menu/",
            ),
            (
                "duplicate_param_name",
                [{"name": "bad", "method": "GET", "path": "/a/{id:U64}/b/{id:U64}"}],
                "duplicate parameter",
                "id",
            ),
        ]

        for label, routes_list, expect_1, expect_2 in conflict_cases:
            with self.subTest(case=label):
                with tempfile.TemporaryDirectory() as tmp:
                    spec = pathlib.Path(tmp) / "routes.json"
                    spec.write_text(json.dumps({"routes": routes_list}), encoding="utf-8")
                    r = run_cmd([sys.executable, str(ROUTES_TOOL), "check", "--spec", str(spec)])
                    self.assertEqual(r.returncode, 1, f"{label} unexpectedly passed: {r.stdout}")
                    self.assertIn(expect_1, r.stderr, f"{label} stderr: {r.stderr}")
                    self.assertIn(expect_2, r.stderr, f"{label} stderr: {r.stderr}")

    def test_cyclic_mount_refused(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = pathlib.Path(tmp)
            (p / "a.json").write_text(
                json.dumps({"routes": [{"name": "a", "method": "GET", "path": "/a"}], "mount": [{"prefix": "/b", "file": "b.json"}]}),
                encoding="utf-8",
            )
            (p / "b.json").write_text(
                json.dumps({"routes": [{"name": "b", "method": "GET", "path": "/b"}], "mount": [{"prefix": "/a", "file": "a.json"}]}),
                encoding="utf-8",
            )
            r = run_cmd([sys.executable, str(ROUTES_TOOL), "check", "--spec", str(p / "a.json")])
            self.assertEqual(r.returncode, 1)
            self.assertIn("cyclic route mount", r.stderr)


class ExampleAuthoringEndToEndTests(unittest.TestCase):
    def test_example_generated_files_up_to_date_and_roc_tests_pass(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = pathlib.Path(tmp)
            gen_routes = p / "Routes.roc"
            gen_views = p / "views"
            r1 = run_cmd(
                [sys.executable, str(ROUTES_TOOL), "build", "--spec", str(EXAMPLE_DIR / "routes.json"), "--out", str(gen_routes)]
            )
            self.assertEqual(r1.returncode, 0, r1.stderr)
            r2 = run_cmd(
                [sys.executable, str(VIEWS_TOOL), "build", "--src", str(EXAMPLE_DIR / "views"), "--out", str(gen_views), "--html-import", "pf.Html"]
            )
            self.assertEqual(r2.returncode, 0, r2.stderr)

            # Committed generated modules in examples/authoring/generated must match fresh output
            self.assertEqual(
                gen_routes.read_text(encoding="utf-8"),
                (EXAMPLE_DIR / "generated" / "Routes.roc").read_text(encoding="utf-8"),
            )
            for name in ("Menu.roc", "About.roc", "DishDetail.roc"):
                self.assertEqual(
                    (gen_views / name).read_text(encoding="utf-8"),
                    (EXAMPLE_DIR / "generated" / name).read_text(encoding="utf-8"),
                )

        # Verify Roc check, test, and portable archive compilation
        rc = run_cmd(["roc", "check", str(EXAMPLE_DIR / "main.roc")], cwd=ROOT)
        self.assertEqual(rc.returncode, 0, rc.stdout + rc.stderr)
        rt = run_cmd(["roc", "test", str(EXAMPLE_DIR / "main.roc")], cwd=ROOT)
        self.assertEqual(rt.returncode, 0, rt.stdout + rt.stderr)

        target = host_roc_target()
        if target:
            with tempfile.TemporaryDirectory() as tmp:
                archive = pathlib.Path(tmp) / "authoring.a"
                rb = run_cmd(
                    ["roc", "build", "--opt=dev", f"--target={target}", f"--output={archive}", str(EXAMPLE_DIR / "main.roc")],
                    cwd=ROOT,
                )
                self.assertEqual(rb.returncode, 0, rb.stdout + rb.stderr)
                self.assertTrue(archive.is_file() and archive.stat().st_size > 0)

    def test_example_compiled_native_zig_roc_http_server_e2e(self) -> None:
        if not WEB_CLI.is_file() or shutil.which("cmake") is None:
            self.skipTest("./web or cmake not available in environment")

        build_env = dict(os.environ)
        if platform.system() == "Darwin" and platform.machine().lower() in ("arm64", "aarch64"):
            hb_bin = pathlib.Path("/opt/homebrew/bin")
            if (hb_bin / "cmake").is_file():
                build_env["PATH"] = str(hb_bin) + os.pathsep + build_env.get("PATH", "")

        with tempfile.TemporaryDirectory() as tmp:
            exe = pathlib.Path(tmp) / ("authoring_app.exe" if os.name == "nt" else "authoring_app")
            rb = subprocess.run(
                [sys.executable, str(WEB_CLI), "build", "--system-libs", str(EXAMPLE_DIR / "main.roc"), "-o", str(exe)],
                cwd=str(ROOT),
                env=build_env,
                capture_output=True,
                text=True,
                timeout=120.0,
            )
            if rb.returncode != 0:
                rb = subprocess.run(
                    [sys.executable, str(WEB_CLI), "build", str(EXAMPLE_DIR / "main.roc"), "-o", str(exe)],
                    cwd=str(ROOT),
                    env=build_env,
                    capture_output=True,
                    text=True,
                    timeout=300.0,
                )
            self.assertEqual(rb.returncode, 0, rb.stdout + rb.stderr)
            self.assertTrue(exe.is_file())

            env = {**os.environ, "ROC_WEB_ADDRESS": "127.0.0.1", "ROC_WEB_PORT": "0"}
            proc = subprocess.Popen(
                [str(exe)],
                env=env,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                start_new_session=True,
            )
            try:
                assert proc.stdout is not None
                port = None
                deadline = time.monotonic() + 20.0
                while time.monotonic() < deadline:
                    line = proc.stdout.readline()
                    if not line:
                        break
                    if line.startswith("LISTEN "):
                        port = int(line.split()[1])
                        break
                self.assertIsNotNone(port, f"Native server failed to listen; rc={proc.poll()}")
                assert port is not None

                # GET / -> escaped HTML + partials + inverse links
                st, hdrs, body = http_request("127.0.0.1", port, "GET", "/")
                text = body.decode("utf-8")
                self.assertEqual(st, 200)
                self.assertIn("text/html", hdrs.get("content-type", ""))
                self.assertIn("<h1>Daily Kitchen &lt;Specials&gt;</h1>", text)
                self.assertIn('<a href="/dishes/2">Chili &quot;Fire&quot; Noodles</a> <em>(spicy)</em>', text)
                self.assertIn('<span class="price">185 kr</span>', text)

                # GET /about -> inferred contract template
                st, _, body = http_request("127.0.0.1", port, "GET", "/about")
                self.assertEqual(st, 200)
                self.assertIn("<h1>About &lt;Our Kitchen&gt;</h1>", body.decode("utf-8"))

                # GET /dishes/1/row -> standalone fragment
                st, _, body = http_request("127.0.0.1", port, "GET", "/dishes/1/row")
                self.assertEqual(st, 200)
                self.assertEqual(
                    body.decode("utf-8"),
                    '<li id="dish-1"><a href="/dishes/1">Roux &amp; Herb Soup</a> — <span class="price">120 kr</span></li>',
                )

                # Static precedence vs typed param + POST + 405 + 404
                st, _, body = http_request("127.0.0.1", port, "GET", "/dishes/new")
                self.assertEqual((st, body), (200, b"New dish form"))

                st, _, body = http_request("127.0.0.1", port, "POST", "/dishes/2")
                self.assertEqual((st, body), (200, b"Updated dish 2"))

                st, hdrs, _ = http_request("127.0.0.1", port, "DELETE", "/dishes/2")
                self.assertEqual(st, 405)
                self.assertEqual(hdrs.get("allow"), "GET, POST")

                st, _, _ = http_request("127.0.0.1", port, "GET", "/dishes/not-a-number")
                self.assertEqual(st, 404)

                st, _, _ = http_request("127.0.0.1", port, "GET", "/missing")
                self.assertEqual(st, 404)

                st, hdrs, _ = http_request("127.0.0.1", port, "GET", "/admin/dishes/2")
                self.assertEqual(st, 405)
                self.assertEqual(hdrs.get("allow"), "DELETE")

                st, _, body = http_request("127.0.0.1", port, "DELETE", "/admin/dishes/2")
                self.assertEqual((st, body), (200, b"Deleted dish 2"))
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


class DevToolTests(unittest.TestCase):
    def _setup_mini_app(self, root: pathlib.Path) -> tuple[pathlib.Path, pathlib.Path, pathlib.Path, pathlib.Path, pathlib.Path]:
        views_src = root / "views"
        views_out = root / "generated" / "views"
        routes_dir = root / "routes"
        routes_out = root / "generated" / "Routes.roc"
        static_dir = root / "static"
        views_src.mkdir(parents=True)
        views_out.mkdir(parents=True)
        routes_dir.mkdir(parents=True)
        static_dir.mkdir(parents=True)

        pf_rel = os.path.relpath((ROOT / "platform" / "main.roc").resolve(), root.resolve()).replace(os.sep, "/")
        (root / "main.roc").write_text(
            f'''app [Context, program] {{ pf: platform "{pf_rel}" }}
import pf.Html
import pf.Web
import generated/Routes
import generated/views/Home

Context : {{}}
program = {{ init!, respond!, shutdown! }}
init! : () => Try(Context, [InitFailed(Str)])
init! = || Ok({{}})
respond! : Web.Request, Context => Try(Web.Response, [RequestFailed(Str)])
respond! = |req, _ctx| Ok(
\tmatch Routes.match_route(req) {{
\t\tMatched(Home) => Html.ok(Home.render({{ title: "Dev App", subtitle: "Live" }}))
\t\tMatched(Item({{ id }})) => Web.text(200, "Item ${{id.to_str()}}")
\t\tNotFound => Web.text(404, "Not found")
\t\tMethodNotAllowed({{ allowed }}) => Web.reply(405, Routes.method_not_allowed_headers(allowed), Str.to_utf8("Method not allowed"))
\t}},
)
shutdown! : Context => {{}}
shutdown! = |_ctx| {{}}
''',
            encoding="utf-8",
        )
        (views_src / "Home.html").write_text(
            "{{%\nCtx : { title : Str, subtitle : Str }\n%}}\n<!doctype html><html><body><h1>{{ title }}</h1><p>{{ subtitle }}</p></body></html>\n",
            encoding="utf-8",
        )
        (routes_dir / "routes.json").write_text(
            json.dumps(
                {
                    "module": "Routes",
                    "routes": [
                        {"name": "home", "method": "GET", "path": "/"},
                        {"name": "item", "method": "GET", "path": "/items/{id:U64}"},
                    ],
                }
            ),
            encoding="utf-8",
        )
        (static_dir / "style.css").write_text("body { color: black; }\n", encoding="utf-8")

        # External build script: runs `roc check main.roc` against real platform/main.roc
        (root / "build_ext.py").write_text(
            """import os, pathlib, subprocess, sys
root = pathlib.Path.cwd()
targets = [root / "main.roc"]
bad = root / "generated" / "views" / "BadHelper.roc"
if bad.exists():
    targets.append(bad)
for roc_file in targets:
    r = subprocess.run(["roc", "check", str(roc_file)], capture_output=True, text=True)
    if r.returncode != 0:
        sys.stderr.write(r.stdout + r.stderr)
        sys.exit(r.returncode)
src = (root / "views" / "Home.html").read_text(encoding="utf-8")
build_id = os.environ.get("DEV_BUILD_ID", "0")
artifact = root / ".build" / "served.html"
artifact.parent.mkdir(parents=True, exist_ok=True)
artifact.write_text(f"<!-- build={build_id} -->\\n" + src, encoding="utf-8")
count_file = root / ".build" / "build_count.txt"
n = int(count_file.read_text()) + 1 if count_file.exists() else 1
count_file.write_text(str(n))
""",
            encoding="utf-8",
        )
        # Lightweight managed HTTP service script serving the built artifact
        (root / "serve_ext.py").write_text(
            """import http.server, os, pathlib, signal, sys
port = int(os.environ["DEV_APP_PORT"])
build_id = os.environ.get("DEV_BUILD_ID", "0")
root = pathlib.Path.cwd()
body_bytes = (root / ".build" / "served.html").read_bytes()

class H(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        return
    def do_GET(self):
        if self.path == "/pid":
            b = f"{os.getpid()}:{build_id}".encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(b)))
            self.end_headers()
            self.wfile.write(b)
            return
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body_bytes)))
        self.end_headers()
        self.wfile.write(body_bytes)

srv = http.server.ThreadingHTTPServer(("127.0.0.1", port), H)
def _stop(*_):
    raise SystemExit(0)
signal.signal(signal.SIGTERM, _stop)
srv.serve_forever()
""",
            encoding="utf-8",
        )
        return views_src, views_out, routes_dir / "routes.json", routes_out, static_dir

    def test_dev_once_succeeds_and_fails_on_broken_template(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            views_src, views_out, routes_spec, routes_out, _ = self._setup_mini_app(root)
            r_ok = run_cmd(
                [
                    sys.executable,
                    str(DEV_TOOL),
                    "once",
                    "--root",
                    str(root),
                    "--views-src",
                    str(views_src),
                    "--views-out",
                    str(views_out),
                    "--html-import",
                    "pf.Html",
                    "--routes-spec",
                    str(routes_spec),
                    "--routes-out",
                    str(routes_out),
                    "--build-cmd",
                    f"{sys.executable} build_ext.py",
                    "--json",
                ]
            )
            self.assertEqual(r_ok.returncode, 0, r_ok.stdout + r_ok.stderr)
            ev = json.loads(r_ok.stdout.strip().splitlines()[-1])
            self.assertTrue(ev["ok"])
            self.assertEqual(ev["active_build"], 1)

            # Break Home.html with a mismatched HTML closing tag & unclosed template tag
            (views_src / "Home.html").write_text("<h1>{{ title }}</h2>\n", encoding="utf-8")
            r_fail = run_cmd(
                [
                    sys.executable,
                    str(DEV_TOOL),
                    "once",
                    "--root",
                    str(root),
                    "--views-src",
                    str(views_src),
                    "--views-out",
                    str(views_out),
                    "--html-import",
                    "pf.Html",
                    "--routes-spec",
                    str(routes_spec),
                    "--routes-out",
                    str(routes_out),
                    "--build-cmd",
                    f"{sys.executable} build_ext.py",
                    "--json",
                ]
            )
            self.assertEqual(r_fail.returncode, 1)
            ev_fail = json.loads(r_fail.stdout.strip().splitlines()[-1])
            self.assertFalse(ev_fail["ok"])
            self.assertEqual(ev_fail["stage"], "views")
            self.assertTrue(any("Home.html:1:" in d["formatted"] for d in ev_fail["diagnostics"]))

    def test_dev_run_preserves_last_good_service_and_supports_markup_reload_and_sse(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            views_src, views_out, routes_spec, routes_out, static_dir = self._setup_mini_app(root)
            app_port = free_tcp_port()
            state_dir = root / ".build" / "dev-state"

            proc = subprocess.Popen(
                [
                    sys.executable,
                    str(DEV_TOOL),
                    "run",
                    "--root",
                    str(root),
                    "--views-src",
                    str(views_src),
                    "--views-out",
                    str(views_out),
                    "--html-import",
                    "pf.Html",
                    "--routes-spec",
                    str(routes_spec),
                    "--routes-out",
                    str(routes_out),
                    "--static-dir",
                    str(static_dir),
                    "--state-dir",
                    str(state_dir),
                    "--build-cmd",
                    f"{sys.executable} build_ext.py",
                    "--run-cmd",
                    f"{sys.executable} serve_ext.py",
                    "--app-port",
                    str(app_port),
                    "--proxy-port",
                    "0",
                    "--poll-interval",
                    "0.05",
                    "--debounce",
                    "0.03",
                ],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                start_new_session=True,
            )
            sse_events: list[tuple[str, dict]] = []
            sse_stop = threading.Event()

            def read_sse(proxy_port: int) -> None:
                try:
                    conn = http.client.HTTPConnection("127.0.0.1", proxy_port, timeout=15.0)
                    conn.request("GET", "/_dev/events")
                    resp = conn.getresponse()
                    cur_event = ""
                    while not sse_stop.is_set():
                        raw = resp.readline()
                        if not raw:
                            break
                        line = raw.decode("utf-8").strip()
                        if line.startswith("event:"):
                            cur_event = line.split(":", 1)[1].strip()
                        elif line.startswith("data:"):
                            payload = json.loads(line.split(":", 1)[1].strip())
                            sse_events.append((cur_event, payload))
                    conn.close()
                except OSError:
                    pass

            try:
                # Wait for status.json to report proxy_url and build 1 ok
                status_file = state_dir / "status.json"
                deadline = time.monotonic() + 15.0
                proxy_port = None
                while time.monotonic() < deadline:
                    if status_file.is_file():
                        st_obj = json.loads(status_file.read_text(encoding="utf-8"))
                        if st_obj.get("proxy_url") and st_obj.get("active_build", 0) >= 1:
                            proxy_port = int(st_obj["proxy_url"].rsplit(":", 1)[1])
                            break
                    time.sleep(0.05)
                self.assertIsNotNone(proxy_port, "dev.py did not reach build 1")
                assert proxy_port is not None

                sse_thread = threading.Thread(target=read_sse, args=(proxy_port,), daemon=True)
                sse_thread.start()
                # Wait for SSE ready event
                t_sse = time.monotonic() + 5.0
                while time.monotonic() < t_sse and not any(e[0] == "ready" for e in sse_events):
                    time.sleep(0.02)
                self.assertTrue(any(e[0] == "ready" for e in sse_events), f"No SSE ready event: {sse_events}")

                # 1. Initial Build 1 serves HTML with reload script injected
                code, _, body = http_request("127.0.0.1", proxy_port, "GET", "/")
                self.assertEqual(code, 200)
                html1 = body.decode("utf-8")
                self.assertIn("<!-- build=1 -->", html1)
                self.assertIn('data-dev-reload="1"', html1)
                _, _, pid1_bytes = http_request("127.0.0.1", proxy_port, "GET", "/pid")
                pid1 = pid1_bytes.decode("utf-8")
                builds_before_static = int((root / ".build" / "build_count.txt").read_text())

                # 2. Static CSS edit triggers fast static markup reload without rebuild or restart
                (static_dir / "style.css").write_text("body { color: navy; }\n", encoding="utf-8")
                st_static = wait_for_status("127.0.0.1", proxy_port, lambda s: s["reload_count"] >= 1)
                self.assertEqual(st_static["state"], "ok")
                self.assertEqual(st_static["active_build"], 1)
                self.assertEqual(int((root / ".build" / "build_count.txt").read_text()), builds_before_static)
                _, _, pid_after_static = http_request("127.0.0.1", proxy_port, "GET", "/pid")
                self.assertEqual(pid_after_static.decode("utf-8"), pid1)
                t_wait = time.monotonic() + 3.0
                while time.monotonic() < t_wait and not any(
                    e[0] == "reload" and e[1].get("kind") == "static_markup" for e in sse_events
                ):
                    time.sleep(0.02)
                self.assertTrue(
                    any(e[0] == "reload" and e[1].get("kind") == "static_markup" for e in sse_events),
                    f"Missing static_markup reload SSE event: {sse_events}",
                )

                # 3. Failing template -> diagnostics reported AND Build 1 still serving untouched!
                prev_pass = st_static["pass_id"]
                (views_src / "Home.html").write_text(
                    "{{%\nCtx : { title : Str }\n%}}\n<h1>{{ broken_field }}</h1>\n",
                    encoding="utf-8",
                )
                st_err = wait_for_status(
                    "127.0.0.1", proxy_port, lambda s: s["pass_id"] > prev_pass and s["state"] == "error"
                )
                self.assertEqual(st_err["active_build"], 1)
                self.assertEqual(st_err["last_good_build"], 1)
                self.assertTrue(any("Home.html:4:" in d["formatted"] for d in st_err["diagnostics"]))

                code_diag, _, diag_body = http_request("127.0.0.1", proxy_port, "GET", "/_dev/diagnostics")
                self.assertEqual(code_diag, 200)
                self.assertIn("broken_field", diag_body.decode("utf-8"))

                # Last good service MUST still serve HTTP 200 with exact same PID!
                code_still, _, body_still = http_request("127.0.0.1", proxy_port, "GET", "/")
                self.assertEqual(code_still, 200)
                self.assertIn("<!-- build=1 -->", body_still.decode("utf-8"))
                _, _, pid_during_err = http_request("127.0.0.1", proxy_port, "GET", "/pid")
                self.assertEqual(pid_during_err.decode("utf-8"), pid1)

                # 3b. Failing route conflict -> diagnostics reported AND Build 1 still serving untouched!
                orig_routes = routes_spec.read_text(encoding="utf-8")
                routes_err_pass = st_err["pass_id"]
                (views_src / "Home.html").write_text(
                    "<!doctype html><html><body><h1>{{ title }}</h1><p>{{ subtitle }}</p></body></html>\n",
                    encoding="utf-8",
                )
                routes_spec.write_text(
                    json.dumps(
                        {
                            "module": "Routes",
                            "routes": [
                                {"name": "a", "method": "GET", "path": "/items/{id:U64}"},
                                {"name": "b", "method": "GET", "path": "/items/{slug:Str}"},
                            ],
                        }
                    ),
                    encoding="utf-8",
                )
                st_rerr = wait_for_status(
                    "127.0.0.1",
                    proxy_port,
                    lambda s: s["pass_id"] > routes_err_pass and s["state"] == "error" and any("route conflict" in d["formatted"] for d in s["diagnostics"]),
                )
                self.assertEqual(st_rerr["active_build"], 1)
                _, _, pid_during_rerr = http_request("127.0.0.1", proxy_port, "GET", "/pid")
                self.assertEqual(pid_during_rerr.decode("utf-8"), pid1)

                # 3c. Failing external build command (Roc type error in BadHelper.roc) -> preserves Build 1!
                b_err_pass = st_rerr["pass_id"]
                routes_spec.write_text(orig_routes, encoding="utf-8")
                bad_roc = views_out / "BadHelper.roc"
                bad_roc.write_text("BadHelper :: [].{\n\tbad : U64\n\tbad = \"not a number\"\n}\n", encoding="utf-8")
                st_berr = wait_for_status(
                    "127.0.0.1",
                    proxy_port,
                    lambda s: s["pass_id"] > b_err_pass and s["state"] == "error" and any("BadHelper.roc" in d["formatted"] for d in s["diagnostics"]),
                )
                self.assertEqual(st_berr["active_build"], 1)
                _, _, pid_during_berr = http_request("127.0.0.1", proxy_port, "GET", "/pid")
                self.assertEqual(pid_during_berr.decode("utf-8"), pid1)

                # 4. Fix BadHelper.roc and update template -> Build 2 compiles, swaps, and pushes SSE reload!
                err_pass = st_berr["pass_id"]
                bad_roc.unlink()
                (views_src / "Home.html").write_text(
                    "<!doctype html><html><body><h1>Updated: {{ title }}</h1><p>{{ subtitle }}</p></body></html>\n",
                    encoding="utf-8",
                )
                st_ok2 = wait_for_status(
                    "127.0.0.1",
                    proxy_port,
                    lambda s: s["pass_id"] > err_pass and s["state"] == "ok" and s["active_build"] == 2,
                )
                self.assertEqual(st_ok2["diagnostics"], [])
                code2, _, body2 = http_request("127.0.0.1", proxy_port, "GET", "/")
                self.assertEqual(code2, 200)
                html2 = body2.decode("utf-8")
                self.assertIn("<!-- build=2 -->", html2)
                self.assertIn("<h1>Updated: {{ title }}</h1>", html2)
                _, _, pid2 = http_request("127.0.0.1", proxy_port, "GET", "/pid")
                self.assertNotEqual(pid2.decode("utf-8"), pid1)

                t_wait2 = time.monotonic() + 3.0
                while time.monotonic() < t_wait2 and not any(
                    e[0] == "reload" and e[1].get("kind") == "rebuild" and e[1].get("build") == 2 for e in sse_events
                ):
                    time.sleep(0.02)
                self.assertTrue(
                    any(e[0] == "reload" and e[1].get("kind") == "rebuild" and e[1].get("build") == 2 for e in sse_events),
                    f"Missing rebuild SSE event: {sse_events}",
                )
            finally:
                sse_stop.set()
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

    def test_contract_preserving_template_markup_reload_hook(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            views_src, views_out, routes_spec, routes_out, _ = self._setup_mini_app(root)
            app_port = free_tcp_port()
            state_dir = root / ".build" / "dev-state"
            reload_log = root / ".build" / "markup_reloads.log"

            (root / "reload_hook.py").write_text(
                f"""import os, pathlib
p = pathlib.Path({str(reload_log)!r})
p.parent.mkdir(parents=True, exist_ok=True)
with p.open("a", encoding="utf-8") as fh:
    fh.write(os.environ.get("DEV_RELOAD_KIND", "") + "\\n")
""",
                encoding="utf-8",
            )

            proc = subprocess.Popen(
                [
                    sys.executable,
                    str(DEV_TOOL),
                    "run",
                    "--root",
                    str(root),
                    "--views-src",
                    str(views_src),
                    "--views-out",
                    str(views_out),
                    "--html-import",
                    "pf.Html",
                    "--routes-spec",
                    str(routes_spec),
                    "--routes-out",
                    str(routes_out),
                    "--state-dir",
                    str(state_dir),
                    "--build-cmd",
                    f"{sys.executable} build_ext.py",
                    "--run-cmd",
                    f"{sys.executable} serve_ext.py",
                    "--markup-reload-cmd",
                    f"{sys.executable} reload_hook.py",
                    "--app-port",
                    str(app_port),
                    "--proxy-port",
                    "0",
                    "--poll-interval",
                    "0.05",
                    "--debounce",
                    "0.03",
                ],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                start_new_session=True,
            )
            try:
                status_file = state_dir / "status.json"
                deadline = time.monotonic() + 15.0
                proxy_port = None
                while time.monotonic() < deadline:
                    if status_file.is_file():
                        st_obj = json.loads(status_file.read_text(encoding="utf-8"))
                        if st_obj.get("proxy_url") and st_obj.get("active_build", 0) >= 1:
                            proxy_port = int(st_obj["proxy_url"].rsplit(":", 1)[1])
                            break
                    time.sleep(0.05)
                self.assertIsNotNone(proxy_port)
                assert proxy_port is not None

                _, _, pid1 = http_request("127.0.0.1", proxy_port, "GET", "/pid")
                builds_1 = int((root / ".build" / "build_count.txt").read_text())

                # Markup-only template edit (same Ctx fields `title` and `subtitle`) -> fast markup hook, no rebuild!
                (views_src / "Home.html").write_text(
                    "<!doctype html><html><body><header><h1>{{ title }}</h1></header><p>{{ subtitle }}</p></body></html>\n",
                    encoding="utf-8",
                )
                st_r = wait_for_status("127.0.0.1", proxy_port, lambda s: s["reload_count"] >= 1)
                self.assertEqual(st_r["active_build"], 1)
                self.assertEqual(int((root / ".build" / "build_count.txt").read_text()), builds_1)
                _, _, pid_after = http_request("127.0.0.1", proxy_port, "GET", "/pid")
                self.assertEqual(pid_after, pid1)
                self.assertIn("template_markup", reload_log.read_text(encoding="utf-8"))

                # Contract-changing template edit (adds `footer`) -> triggers full rebuild;
                # updating main.roc alongside Home.html verifies full Roc type-checked rebuild!
                (views_src / "Home.html").write_text(
                    "<!doctype html><html><body><h1>{{ title }}</h1><p>{{ subtitle }}</p><footer>{{ footer }}</footer></body></html>\n",
                    encoding="utf-8",
                )
                (root / "main.roc").write_text(
                    (root / "main.roc").read_text(encoding="utf-8").replace(
                        '{ title: "Dev App", subtitle: "Live" }',
                        '{ title: "Dev App", subtitle: "Live", footer: "v2" }',
                    ),
                    encoding="utf-8",
                )
                st_b2 = wait_for_status("127.0.0.1", proxy_port, lambda s: s["active_build"] == 2)
                self.assertEqual(st_b2["state"], "ok")
                self.assertEqual(int((root / ".build" / "build_count.txt").read_text()), builds_1 + 1)
                _, _, pid2 = http_request("127.0.0.1", proxy_port, "GET", "/pid")
                self.assertNotEqual(pid2, pid1)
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


if __name__ == "__main__":
    unittest.main(verbosity=2)
