# Application Authoring Tools

This document describes the application authoring layer for Roc 0.1.0 web applications:

- [platform/Html.roc](../platform/Html.roc): opaque, HTML-escaped markup module and opt-in native `ViewPlan` (`Host.perform! "view.*"`) shim exposed by the platform.
- [tools/views.py](../tools/views.py): template, partial, and fragment compiler producing ordinary Roc modules and optional portable `RFVW`/`RFVB` bytecode resources.
- [tools/view_hot.py](../tools/view_hot.py): zero-rebuild markup hot-reload coordinator classifying compatible literal-only edits vs. structural/type rebuilds.
- [native/views.h](../native/views.h) / [native/views.c](../native/views.c): portable C11 + `libuv` bytecode VM and dev-only atomic sidecar engine.
- [tools/routes.py](../tools/routes.py): composable JSON route specification compiler with typed parameters, inverse links, conflict detection, and 404/405 support.
- [tools/dev.py](../tools/dev.py): development loop coordinating generation, external compilation, diagnostics, last-good-service preservation, and markup reload.
- [examples/authoring/](../examples/authoring/): end-to-end example application exercising pure typed views and routes.
- [examples/view_hot/](../examples/view_hot/): end-to-end example application exercising opt-in `render!` / `ViewPlan` native bytecode execution and zero-rebuild markup hot reload.

All build-time tools use only the Python 3 standard library. Generated views and routes are ordinary Roc 0.1.0 modules that compile and link natively with the application archive into the Zig/C host binary on every supported target—no target-specific binary section patching or runtime template filesystem lookup is required.

---

## 1. `platform/Html.roc`

`Html` is an opaque nominal type (`Html :: [Html(Str)]`). Plain `Str` values cannot be used where `Html` is expected without passing through `Html.text` (which escapes HTML special characters) or explicitly opting into trusted markup with `Html.raw`.

### Public API

| Symbol | Type | Behavior |
|---|---|---|
| `Html.Attr` | `{ name : Str, value : Str }` | Element attribute record; `value` is always HTML-escaped. |
| `Html.content_type` | `Str` | `"text/html; charset=utf-8"` |
| `Html.empty` | `Html` | Empty HTML fragment. |
| `Html.escape` | `Str -> Str` | Escapes `&`, `<`, `>`, `"`, `'` on UTF-8 bytes without altering multi-byte sequences. |
| `Html.escape_attr` | `Str -> Str` | Escapes attribute values (`&`, `<`, `>`, `"`, `'`). |
| `Html.text` | `Str -> Html` | HTML-escapes plain text into `Html`. |
| `Html.raw` | `Str -> Html` | Wraps trusted pre-escaped HTML without further escaping. |
| `Html.append` | `Html, Html -> Html` | Concatenates two fragments. |
| `Html.concat` | `List(Html) -> Html` | Concatenates a list of fragments. |
| `Html.join` | `List(Html), Html -> Html` | Joins fragments with a separator. |
| `Html.when` | `Bool, Html -> Html` | Returns the fragment when `Bool.True`, else `Html.empty`. |
| `Html.when_lazy` | `Bool, (() -> Html) -> Html` | Evaluates the thunk only when `Bool.True`. |
| `Html.each` | `List(a), (a -> Html) -> Html` | Maps items to `Html` and concatenates them. |
| `Html.attr` | `Str, Str -> Attr` | Constructs an `Attr` record. |
| `Html.element` | `Str, List(Attr), List(Html) -> Html` | Renders `<tag attr="escaped">children</tag>`. Tag/attribute names must be static HTML names. |
| `Html.void_element` | `Str, List(Attr) -> Html` | Renders HTML5 void element `<tag attr="escaped">`. |
| `Html.is_safe_url` | `Str -> Bool` | Allows relative URLs and `http:`, `https:`, `mailto:`, `tel:` schemes; rejects `javascript:`, `vbscript:`, `data:`, and protocol-relative `//` URLs. |
| `Html.safe_url` | `Str -> Str` | Returns the URL if `is_safe_url` is `Bool.True`, else `""`. |
| `Html.to_str` | `Html -> Str` | Extracts rendered HTML string. |
| `Html.to_utf8` | `Html -> List(U8)` | Extracts UTF-8 bytes. |
| `Html.is_empty` | `Html -> Bool` | True when rendered HTML is empty. |
| `Html.response` | `U16, Html -> Web.Response` | Constructs a `Web.Response` via `Web.html(status, to_str(doc))`. |
| `Html.ok` | `Html -> Web.Response` | Shorthand for `Web.html(200, to_str(doc))`. |
| `Html.is_eq` | `Html, Html -> Bool` | Enables `==` and `!=` on `Html` values in tests. |

Integration with `pf.Web`:

```roc
# Direct Web.Response via Html.ok / Html.response (backed by Web.html)
Html.ok(Menu.render(ctx))
# Or explicitly with Web.html / Web.reply:
Web.html(200, Html.to_str(Menu.render(ctx)))
```

---

## 2. Typed Templates (`tools/views.py`)

### Discovery and File Conventions

- Supported template extensions: `.html` and `.rocstache`.
- Renderable page templates use PascalCase filenames (e.g., `Menu.html` -> `Menu.roc`, `admin/Users.html` -> `admin/Users.roc`).
- Partial-only templates begin with `_` (e.g., `_Head.html`, `_Price.html`) or contain a `partial` line inside `{{% ... %}}`. Partial-only files are inlined into callers and do not produce standalone `.roc` files.
- Stem collisions (e.g., both `Menu.html` and `Menu.rocstache`) are rejected.
- Stale `.roc` files previously written by `tools/views.py` (identified by the `# Generated by tools/views.py from ...` header) are removed automatically when their source template is deleted; hand-written `.roc` modules in the output directory are never modified or deleted.

### Template Syntax

#### Optional Header Block (`{{% ... %}}`)

Must appear first in the file when present:

```html
{{%
import ../Fmt
import Routes
Dish : { id : U64, name : Str, price : U32, spicy : Bool }
## Context record for the menu page.
Ctx : { title : Str, notice : Html, dishes : List(Dish) }
%}}
```

- `import <path>`: emitted directly in the generated `.roc` module (also propagated from inlined partials). Supports sibling, child, package (`pf.Html`), and relative parent (`../../Fmt`) imports.
- `partial`: marks the file as partial-only.
- Type aliases (`Dish : ...`) and `Ctx : { ... }`: supports `Str`, `Bool`, `Html`, `U8`–`U128`, `I8`–`I128`, `F32`, `F64`, `Dec`, `List(...)`, nested records `{ ... }`, local aliases, and qualified external types (e.g., `Routes.Route`).

#### Tags

| Tag | Semantics |
|---|---|
| `{{ path }}` | Escaped value via `Html.text(...)`. If the annotated field type is `Html`, emits it directly without double-escaping. Printing non-`Str`/non-`Html` paths (e.g., `U32`) is a compile-time error. |
| `{{ expr }}` | Inline Roc expression evaluating to `Str`, escaped via `Html.text(...)`. Context field roots rewrite to `ctx.<field>`; section binders stay in scope. |
| `{{{ path_or_expr }}}` | Explicit unescaped raw output via `Html.raw(...)` (or direct `Html` when typed `Html`). |
| `{{#path \|binder\|}}...{{/path}}` | Section with an explicit named binder. Iterates a `List(...)` via `Html.each`, or binds an annotated record. Shadowing an outer binder or `Ctx` field is refused. |
| `{{?path}}...{{/path}}` | Conditional requiring `Bool`. |
| `{{^path}}...{{/path}}` | Inverted section for an empty `List(...)` or `Bool.False`. |
| `{{> PartialName}}` | Inlines another template in the current lexical scope (relative to `--src`, without extension). Cycles and missing partials are refused; errors report the include chain. |
| `{{$FragName}}...{{/FragName}}` | Named PascalCase fragment rendered in place AND exposed as a standalone nested namespace (`Page.FragName.Ctx`, `Page.FragName.fragment`, `Page.FragName.fragment_str`). A fragment inside a section may only read its enclosing section's binder. |
| `{{! comment }}` | Comment omitted from output. |

Standalone lines containing only whitespace and non-outputting tags (`#`, `?`, `^`, `/`, `!`, `>`, `$`, header block) are trimmed per Mustache standalone-tag rules.

Expanded pages (with partials inlined) are also checked for HTML element balance (mismatched closing tags, stray closing tags, void element closing tags, and unclosed elements).

#### Annotated vs. Inferred Contracts

- **Annotated**: When `Ctx : { ... }` is declared, every path, section, conditional, inverted section, partial, fragment, and expression root is checked against `Ctx` at template compile time with `file:line:col` diagnostics.
- **Inferred**: When `Ctx` is omitted, `tools/views.py` infers the record contract from tag usage:
  - `{{ x }}` / `{{{ x }}}` -> `Str`
  - `{{?x}}` -> `Bool`
  - `{{#xs |x|}}` -> `List(<inferred x>)`
  - `{{^x}}` -> `List(...)` if also iterated, otherwise `Bool`
  - `a.b.c` -> nested record `{ a : { b : { c : ... } } }`
  - Conflicting inferences (e.g., using a field as both `Str` and `Bool`) fail at compile time.
  - If a field is only read inside an inline Roc expression whose type cannot be inferred from tags alone (e.g., `{{ Fmt.price_kr(price) }}` with no `Ctx`), compilation fails with a diagnostic instructing you to declare `Ctx` in `{{% ... %}}`.

### Generated Roc Module Interface

For a template `Menu.html` with fragment `{{$Row}}`:

```roc
Menu :: [].{
    Ctx : { ... }

    Row :: [].{
        Ctx : { ... }
        fragment : { ..., .. } -> Html
        fragment_str : { ..., .. } -> Str
    }

    render : Ctx -> Html
    render_str : Ctx -> Str
}
```

### CLI Interface (`tools/views.py`)

```bash
python3 tools/views.py build --src <dir> --out <dir> [--html-import pf.Html] [--manifest <file>] [--check-roc] [--json]
python3 tools/views.py check --src <dir> [--html-import pf.Html] [--json]
python3 tools/views.py inspect --src <dir> [--html-import pf.Html] [--json]
```

- **Exit codes**: `0` on success, `1` on template/validation/Roc-check errors, `2` on invalid CLI arguments.
- **Diagnostics**: Written to `stderr` as `<file>:<line>:<col>: <message>` (or in JSON `"diagnostics"` when `--json` is passed).
- **Atomicity**: All templates are parsed, checked, and rendered in memory before writing any `.roc` file. On error, existing generated `.roc` files remain untouched. Files are only rewritten when content changes.
- **JSON output (`--json` / `--manifest`)**:
  ```json
  {
    "ok": true,
    "src": "...",
    "out": "...",
    "html_import": "pf.Html",
    "templates": [
      {
        "name": "Menu",
        "module": "Menu",
        "source": "Menu.html",
        "output": ".../Menu.roc",
        "inferred": false,
        "ctx": "{ ... }",
        "imports": ["../../Fmt", "../Routes"],
        "partials": ["_Head", "_Price", "_Foot"],
        "fragments": [{ "name": "Row", "ctx": "{ ... }", "enclosing_binder": "dish" }],
        "contract_hash": "...",
        "output_hash": "..."
      }
    ],
    "partials": ["_Foot", "_Head", "_Price"],
    "written_files": [],
    "unchanged_files": [],
    "removed_files": [],
    "contract_hash": "<sha256>",
    "markup_hash": "<sha256>",
    "diagnostics": []
  }
  ```

### Python Import Interface

```python
from tools import views
result = views.compile_views(
    src_dir=Path("examples/authoring/views"),
    out_dir=Path("examples/authoring/generated"),
    html_import="pf.Html",
    write=True,
)
# Raises views.ViewError (with `.diagnostics`) on failure.
```

---

## 3. Data-Driven Composable Routes (`tools/routes.py`)

### Route Specification Schema (JSON)

```json
{
  "module": "Routes",
  "routes": [
    { "name": "home", "method": "GET", "path": "/" },
    { "name": "dish_new", "method": "GET", "path": "/dishes/new" },
    { "name": "dish_show", "method": "GET", "path": "/dishes/{id:U64}" },
    { "name": "dish_update", "method": "POST", "path": "/dishes/{id:U64}" },
    { "name": "static_asset", "method": "GET", "path": "/static/{*path}" }
  ],
  "groups": [
    {
      "prefix": "/api",
      "name_prefix": "api_",
      "routes": [{ "name": "health", "method": "GET", "path": "/health" }]
    }
  ],
  "mount": [
    { "prefix": "/admin", "name_prefix": "admin_", "file": "admin.routes.json" }
  ]
}
```

- **Methods**: `GET`, `HEAD`, `POST`, `PUT`, `PATCH`, `DELETE`, `OPTIONS`. Either `"method": "GET"` or `"methods": ["GET", "HEAD"]` (multi-method entries derive `<name>_<method_lower>`).
- **Groups & Mounts**: Composable recursively via `groups` and external `mount` files (resolved relative to the declaring file, with mount cycle detection).
- **Typed Parameters**:
  - `{name}` or `{name:Str}`: non-empty RFC 3986 percent-decoded single path segment (`+` stays literal `+`).
  - `{name:U64}`, `{name:U32}`, `{name:U16}`: unsigned decimal integers.
  - `{name:I64}`, `{name:I32}`: signed decimal integers.
  - `{name:Bool}`: `"true"` or `"false"`.
  - `{*name}` or `{*name:Str}`: final catch-all wildcard capturing 0 or more trailing segments (percent-decoded per segment, joined by `/`).

### Conflict Detection and Precedence

For every pair of routes sharing an HTTP method, `tools/routes.py` computes whether their matched URL languages intersect:

- Precedence per position: `static > param > wildcard`.
- A route `A` is allowed alongside an intersecting route `B` only when one is strictly more specific at every segment position (for example, `GET /dishes/new` vs `GET /dishes/{id:U64}`, or `GET /files/docs/{*path}` vs `GET /files/{*path}`).
- Ambiguous overlaps are refused at compile time with a concrete conflicting witness path:
  - Exact duplicates (`GET /menu` vs `GET /menu`)
  - Same-position overlapping parameters (`GET /dishes/{id:U64}` vs `GET /dishes/{slug:Str}` -> witness `"/dishes/1"`)
  - Cross-segment ambiguities (`GET /users/{id:U64}/profile` vs `GET /users/42/{section:Str}` -> witness `"/users/42/profile"`)
  - Duplicate wildcards (`GET /files/{*a}` vs `GET /files/{*b}`)
  - Duplicate route names or colliding PascalCase Roc tag names
- Routes with different HTTP methods on the same path (e.g., `GET /dishes/{id:U64}` and `POST /dishes/{id:U64}`) coexist and produce `405 Method Not Allowed` with the exact `Allow` header (`GET, POST`) for other methods.

### Generated Roc Module Interface

The generated module has zero external dependencies and exposes:

| Symbol | Type | Purpose |
|---|---|---|
| `Route` | `[Home, DishShow({ id : U64 }), ...]` | Exhaustive tag union of all routes with typed param payloads. |
| `MatchResult` | `[Matched(Route), NotFound, MethodNotAllowed({ allowed : List(Str) })]` | Match outcome distinguishing 200 match, 404, and 405. |
| `match_request` | `Str, Str -> MatchResult` | Matches `(method, target)` after stripping `?query` and `#fragment`. |
| `match_route` | `{ method : Str, target : Str, .. } -> MatchResult` | Matches any request record directly. |
| `href` | `Route -> Str` | Type-safe RFC 3986 percent-encoded inverse link builder. |
| `href_with_query` | `Route, List({ key : Str, value : Str }) -> Str` | Inverse link with percent-encoded query string. |
| `<name>_path` | `Str` or `{ <params>, .. } -> Str` | Per-route inverse link helper; parameterized helpers accept open records so domain records (e.g., `dish`) can be passed directly in templates. |
| `method_of` | `Route -> Str` | Returns the HTTP method string for a route. |
| `allow_header` | `List(Str) -> Str` | Formats `Allow` header value (e.g., `"GET, POST"`). |
| `method_not_allowed_headers` | `List(Str) -> List({ name : Str, value : Str })` | Standard `allow` + `content-type` headers for `Web.reply(405, Routes.method_not_allowed_headers(allowed), Str.to_utf8("Method not allowed"))`. |
| `encode_segment` / `decode_segment` | `Str -> Str` / `Str -> Try(Str, [BadEncoding])` | RFC 3986 path segment percent-coding helpers. |

### Reading query fields

Import `pf.Url` to read a field from `request.target`. The published v0.1.0
SDK predates this helper. Use the current source platform or an SDK built
from it. For example, a guide page can link back to the step that opened it.

```roc
link = Routes.href_with_query(Guide, [{ key: "from", value: "cup.4" }])
origin = Url.query_param_from_target(request.target, "from").ok_or("")
```

`Url.query_param_from_target` returns `Ok(value)` for the first matching name and
`Err(NotFound)` for an absent name. Both `?from` and `?from=` give `Ok("")`.
The example uses `.ok_or("")` because the guide treats missing and empty alike.
Names and values use form decoding. A raw `+` means a space, `%2B` means a plus,
malformed percent escapes stay literal, and invalid UTF-8 becomes `�`. The lookup
ignores empty fields between ampersands and stops at a literal `#`.

### CLI Interface (`tools/routes.py`)

```bash
python3 tools/routes.py build --spec <file> --out <file> [--module Routes] [--manifest <file>] [--check-roc] [--json]
python3 tools/routes.py check --spec <file> [--module Routes] [--json]
python3 tools/routes.py inspect --spec <file> [--module Routes] [--json]
```

- **Exit codes**: `0` on success, `1` on spec/conflict/Roc-check errors, `2` on invalid CLI arguments.
- **Python Import Interface**:
  ```python
  from tools import routes
  result = routes.compile_routes(
      spec_path=Path("examples/authoring/routes.json"),
      out_path=Path("examples/authoring/generated/Routes.roc"),
      write=True,
  )
  # Raises routes.RouteError (with `.diagnostics`) on failure.
  ```

---

## 4. Development Supervisor (`tools/dev.py`)

`tools/dev.py` watches source files by SHA-256 content hash (ignoring generated outputs and state directories), runs view and route code generation, invokes an external build command, preserves the last good running service on build/template/route errors, and provides markup reload.

### CLI Interface (`tools/dev.py`)

Single-pass build/check mode:

```bash
python3 tools/dev.py once \
  --root <app_dir> \
  [--views-src <dir> --views-out <dir> --html-import pf.Html] \
  [--routes-spec <file> --routes-out <file> --routes-module Routes] \
  [--build-cmd "<external build command>"] \
  [--state-dir <dir>] [--build-timeout 120] [--json]
```

Continuous watch/reload mode:

```bash
python3 tools/dev.py run \
  --root <app_dir> \
  [--views-src <dir> --views-out <dir> --html-import pf.Html] \
  [--routes-spec <file> --routes-out <file> --routes-module Routes] \
  [--build-cmd "<external build command>"] \
  [--run-cmd "<command to start built service>"] \
  [--app-host 127.0.0.1 --app-port <port>] \
  [--proxy-host 127.0.0.1 --proxy-port <port>] [--no-reload-inject] \
  [--static-dir <dir>] \
  [--markup-reload-cmd "<cmd>" | --markup-reload-signal USR1] \
  [--watch <extra_path>] \
  [--state-dir <dir>] \
  [--poll-interval 0.15] [--debounce 0.05] [--ready-timeout 10] [--build-timeout 120] \
  [--max-passes <N>] [--json]
```

- **Exit codes**:
  - `once`: `0` if generation and `--build-cmd` succeed, `1` on failure.
  - `run`: `0` on clean `SIGINT`/`SIGTERM` or `--max-passes` completion.
- **Environment variables passed to external commands**:
  - `DEV_PASS_ID`: monotonic pass counter (`1`, `2`, ...).
  - `DEV_BUILD_ID`: build number for successful builds.
  - `DEV_ROOT`: resolved application root path.
  - `DEV_STATE_DIR`: directory containing `status.json` and `diagnostics.txt`.
  - `DEV_APP_HOST`, `DEV_APP_PORT`, `DEV_PROXY_PORT`: configured addresses when set.
  - `DEV_VIEWS_CONTRACT_CHANGED`: `"1"` if any template contract (`Ctx`, fragments, or imports) changed since the last good build, `"0"` for markup-only template edits.
  - `DEV_CHANGED_FILES`: `os.pathsep`-delimited list of changed files for the pass.
  - `DEV_RELOAD_KIND`: `"static"` or `"template_markup"` for `--markup-reload-cmd`.

### State Files & Dev Proxy Endpoints

`tools/dev.py` atomically writes `<state-dir>/status.json` and `<state-dir>/diagnostics.txt` after every pass. When `--proxy-port` is enabled (including `--proxy-port 0` for an OS-assigned ephemeral port), `tools/dev.py` starts a Python stdlib reverse proxy forwarding traffic to `--app-host:--app-port` and exposing:

- `GET /_dev/status`: JSON status (`state`, `pass_id`, `active_build`, `last_good_build`, `reload_count`, `service_running`, `service_pid`, `proxy_url`, `views_contract_hash`, `views_markup_hash`, `routes_hash`, `diagnostics`).
- `GET /_dev/diagnostics`: plain-text formatted diagnostics (empty when healthy).
- `GET /_dev/events`: Server-Sent Events stream emitting `event: ready`, `event: reload`, and `event: error`.
- Proxied `text/html` responses receive a small `<script data-dev-reload="1">` snippet (unless `--no-reload-inject` is passed) that listens on `/_dev/events` and reloads on `event: reload`.

### Last-Good-Service Preservation & Markup Reload Boundaries

- **Preservation**: Existing generated `.roc` files are not overwritten when template or route generation fails, and the running `--run-cmd` service is only stopped *after* generation and `--build-cmd` succeed. If any stage fails, the previously running build continues serving requests uninterrupted while diagnostics are reported on `stderr`, in `diagnostics.txt`, and at `/_dev/status`.
- **Static markup/CSS reload (`--static-dir`)**: Edits inside `--static-dir` skip codegen, `--build-cmd`, and service restart, emitting an SSE `reload` (`kind: "static_markup"`) immediately.
- **Template edits (portable linked Roc modules)**: Because templates compile into ordinary Roc modules linked into the compiled binary, editing a template regenerates its `.roc` module, runs `--build-cmd`, swaps the service on success, and triggers an SSE `reload` (`kind: "rebuild"`). If an application also provides `--markup-reload-cmd` or `--markup-reload-signal`, contract-preserving template edits (`DEV_VIEWS_CONTRACT_CHANGED=0`) run that fast hook without restarting the service; contract changes always trigger `--build-cmd`.

---

## 5. Root CLI & Generation-ABI Integration Contract

The root `./zal` CLI and in-process native generation reloader (`tools/hot.py`) can integrate authoring generation directly while `tools/dev.py` remains an authoring/diagnostics and last-good read-only build supervisor:

1. **Direct Python hook inside `./zal build` and `tools/hot.py` (`generate()` callback)**:
   ```python
   from pathlib import Path
   from tools import routes as routes_tool
   from tools import views as views_tool

   def generate_app_sources(app_dir: Path) -> dict:
       summary = {}
       gen = app_dir / "generated"
       routes_spec = app_dir / "routes.json"
       if routes_spec.is_file():
           summary["routes"] = routes_tool.compile_routes(
               spec_path=routes_spec,
               out_path=gen / "Routes.roc",
               manifest_path=gen / "routes.json",
               write=True,
           )
       for name in ("templates", "views"):
           views_src = app_dir / name
           if views_src.is_dir():
               summary[name] = views_tool.compile_views(
                   src_dir=views_src,
                   out_dir=gen,
                   html_import="pf.Html",
                   manifest_path=gen / f"{name}.json",
                   write=True,
               )
       return summary
   ```
   - Both functions validate all inputs in memory and raise `views.ViewError` / `routes.RouteError` (each carrying `.diagnostics` with `file`, `line`, `col`, `message`, `formatted`) **before** writing any file, so previously generated `.roc` files and the active native generation stay intact on failure.
   - Rewrites are atomic (temp file + `os.replace`) and content-checked (unchanged `.roc` files are not rewritten).
   - When `--manifest` is passed, stale `.roc` pruning is scoped to outputs previously recorded in that manifest, allowing `templates/` and `views/` to share `generated/` safely alongside `Routes.roc` and database modules.
   - `summary["views"]["contract_hash"]` changes only when a template's `Ctx`, fragment contracts, or imports change; `summary["views"]["markup_hash"]` changes on any template markup edit.
   - Because views and routes emit ordinary Roc 0.1.0 modules linked into the compiled app archive/shared library, any template or route edit compiles straight into the next native Roc generation without restarting the HTTP listener when driven by `tools/hot.py`.

2. **Subprocess CLI invocation (`tools/views.py`, `tools/routes.py`, `tools/dev.py`)**:
   ```bash
   python3 tools/routes.py build --spec examples/authoring/routes.json --out examples/authoring/generated/Routes.roc --manifest examples/authoring/generated/routes.json --json
   python3 tools/views.py build --src examples/authoring/views --out examples/authoring/generated --html-import pf.Html --manifest examples/authoring/generated/views.json --json
   # Standalone authoring/diagnostics + last-good build supervisor:
   python3 tools/dev.py once \
     --root examples/authoring \
     --views-src examples/authoring/views \
     --views-out examples/authoring/generated \
     --routes-spec examples/authoring/routes.json \
     --routes-out examples/authoring/generated/Routes.roc \
     --build-cmd "roc check main.roc" \
     --json
   ```

---

## 6. Opt-In Native `render!`, Portable Linked Resources, and Zero-Rebuild Markup Hot Reload

Existing pure typed `render` / `render_str` and fragment `fragment` / `fragment_str` functions continue to work unchanged. Applications that want native template execution from portable linked resources and zero-rebuild markup hot reload in development can opt in either:

- **Per template**: add `hot` (or `plan`) on its own line inside the template's `{{% ... %}}` header block, or
- **Project-wide**: pass `--plan` (alias `--hot`) to `python3 tools/views.py build`.

### Generated Opt-In API & Portable Linked Resources

For each opt-in template (e.g., `views/Board.html`), `tools/views.py` emits:

1. `generated/Board.vbc.b64`: portable base64-encoded `RFVW` v1 binary bytecode containing uniquely indexed static literal opcodes (`OP_LITERAL`), typed dynamic slot opcodes (`OP_SLOT_TEXT`, `OP_SLOT_HTML`), control-flow opcodes (`OP_BRANCH_BEGIN/END`, `OP_EACH_BEGIN/END`, `OP_SCOPE_BEGIN/END`, `OP_FRAGMENT_CALL`), entry points for `__main__` and every standalone `{{$Fragment}}`, a 32-byte SHA-256 **structural/contract digest**, and a 32-byte body SHA-256 checksum.
2. `generated/Board.roc`: embeds the compiled default resource via `import "Board.vbc.b64" as rf_view_default_bytecode : Str` (linked portably into the Roc archive on macOS, Linux, and native Windows x64 with zero linker-script or section-patching hacks), preserves all pure `render`/`fragment` functions, and adds:
   - `Board.view_name : Str`, `Board.structural_digest : Str`, `Board.default_bytecode : Str`
   - `Board.plan : Ctx -> Html.ViewPlan`
   - `Board.render! : Ctx => Try(Html, Html.ViewError)`
   - `Board.render_str! : Ctx => Try(Str, Html.ViewError)`
   - On each standalone fragment `Frag`: `Frag.fragment_slots`, `Frag.fragment_plan`, `Frag.fragment!`, `Frag.fragment_str!`.
3. Optional C resource header (`--c-resources <path>`): emits portable static `const uint8_t[]` arrays and an `RFVB` v1 multi-view bundle loadable directly from C via `rf_view_register_resource()` or `rf_view_register_bundle()`.

### Platform `Html` ViewPlan Shim (`Host.perform! "view.*"`)

`platform/Html.roc` exposes an opaque `Html.Slot` type (`Html.slot_text`, `Html.slot_html`, `Html.slot_raw`, `Html.slot_branch`, `Html.slot_branch_lazy`, `Html.slot_each`, `Html.slot_scope`), `Html.ViewPlan`, `Html.ViewError`, and:

- `Html.render_plan! : ViewPlan => Try(Html, ViewError)` — calls `Host.perform! "view.render"` (lazily calling `"view.register"` once with the embedded compiled default bytecode on first render).
- `Html.render_plan_str! : ViewPlan => Try(Str, ViewError)`
- `Html.view_status! : Str => Try(Str, ViewError)` — queries registered views, active source (`"default"` vs `"sidecar"`), generation, revision, hot-swap/rejection counters, and last error.
- `Html.view_reload! : Str => Try(Str, ViewError)` — requests a dev-sidecar scan (no-op in production).

### Security, Escaping, and Stale-Generation Guarantees

- **No text search-and-replace**: The native bytecode VM (`native/views.c`) executes uniquely indexed `OP_LITERAL(lit_idx)` instructions directly alongside typed dynamic slots. Static markup updates can never alter or corrupt rendered user strings even when user data matches old markup literals.
- **Preserved escaping and nesting**: `OP_SLOT_TEXT` performs UTF-8-preserving HTML escaping (`&`, `<`, `>`, `"`, `'`), while `OP_SLOT_HTML` emits already-escaped `Html` fragments or explicit `{{{ raw }}}` values without double-escaping. Loops, conditionals, record scopes, and standalone fragments execute with bounded stack depth, step count, and output byte caps.
- **Development-only atomic sidecars**: Reading sidecars from `ROC_WEB_VIEW_DEV_DIR` is strictly gated on `-DRF_DEV_HOST` (enabled only in `./zal dev`). Production binaries (`./zal build` / `./zal run`) ignore `ROC_WEB_VIEW_DEV_DIR` completely and always execute embedded compiled defaults.
- **Structural/contract digest & safety-context gate**: `tools/view_hot.py` hashes the view name, `Ctx` contract, imports, fragments, normalized opcode skeleton (excluding literal bytes), dynamic expressions/types, and HTML safety contexts (`html_escaped`, `attr_url`, `attr_active`, `raw_script_style`, `tag_unquoted`, `html_trusted`).
  - Compatible markup-only edits (including inside partials and standalone fragments) atomically write `<sidecar_dir>/<encoded_view>.vbc` (temp file + `fsync` + `os.replace`) with **zero Roc rebuild, same process, unchanged `init!` counter, and unchanged `Context`**.
  - Syntax, HTML-balance, or type errors write no sidecar and preserve the last good view with `file:line:col` diagnostics.
  - Structural, type, expression, template-set, or escaping-context changes (e.g., `{{ x }}` -> `{{{ x }}}`, moving text into `<script>`, `<a href=...>`, or an unquoted attribute) return `rebuild_required` (exit code `2`) so `tools/hot.py` runs the existing compiled Roc generation reload path.
- **Stale-generation & corruption guards**: Every sidecar binds `structural_digest`, `base_default_sha256`, `generation`, monotonic `revision`, and `body_sha256`. Corrupt/truncated sidecars, mismatched digests, revision rollbacks, or stale sidecars left over from an earlier compiled generation are rejected atomically while keeping the active valid view serving uninterrupted.

### CLI Usage (`tools/view_hot.py`)

```bash
python3 tools/view_hot.py init   --app-dir examples/view_hot --sidecar-dir /tmp/views --generation 0 --json
python3 tools/view_hot.py apply  --app-dir examples/view_hot --sidecar-dir /tmp/views --generation 0 --json
python3 tools/view_hot.py sync   --app-dir examples/view_hot --sidecar-dir /tmp/views --generation 1 --json
python3 tools/view_hot.py status --sidecar-dir /tmp/views --json
```

Exit codes for `apply`: `0` (`hot_swapped` or `noop`), `1` (`error`, last good view preserved), `2` (`rebuild_required`).

---

## 7. Attributions

Template syntax concepts (explicit section binders `{{#items |item|}}`, boolean conditionals `{{?flag}}`, inverted sections `{{^items}}`, header contract blocks `{{% ... %}}`, scoped partials `{{> Name}}`, and standalone fragments `{{$Row}}...{{/Row}}`) are inspired by the Rocstache template design in `roux` (Copyright (c) 2026 y2k, MIT License) and Mustache. All code in `platform/Html.roc`, `tools/views.py`, `tools/routes.py`, `tools/dev.py`, `examples/authoring/`, and `tests/authoring*` is an original implementation targeting portable Roc 0.1.0 modules.

Run `web lsp` over standard I/O for editor diagnostics, template field and HTML element completion, and context hover. Unsaved buffer content participates in the same template analysis as the build. The integrated `web dev` listener exposes its build status and generated catalogs at `/_dev`. It holds the previous code generation until the last in-flight request or stream releases it.
