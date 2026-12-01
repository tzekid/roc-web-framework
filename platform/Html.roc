import Host
import Web
import Sse

## Checked, escaped HTML construction and serialization.
##
## `Html` is an opaque type: plain strings cannot be treated as HTML without
## passing through `Html.text` (which HTML-escapes them) or explicitly opting
## into trusted markup via `Html.raw`.
Html :: [Html(Str)].{

	## An HTML element attribute. Values are always HTML-escaped when rendered.
	Attr : { name : Str, value : Str }

	## Opaque typed dynamic slot passed into a native `ViewPlan`.
	Slot :: [Slot(Str)]

	## Error returned when native view bytecode registration or rendering fails.
	ViewError : [ViewFailed(Str)]

	## Checked native view execution plan pairing an embedded default RFVW
	## bytecode resource with typed dynamic slots and a structural contract digest.
	ViewPlan : {
		view : Str,
		entry : Str,
		digest : Str,
		default_hash : Str,
		default_bytecode : Str,
		slots : List(Slot),
	}

	## Canonical Content-Type header value for UTF-8 HTML responses.
	content_type : Str
	content_type = "text/html; charset=utf-8"

	## Structural equality for tests and pure assertions.
	is_eq : Html, Html -> Bool
	is_eq = |Html(a), Html(b)| a == b

	## Empty HTML fragment.
	empty : Html
	empty = Html("")

	## Escape `&`, `<`, `>`, `"`, and `'` for safe inclusion in HTML text
	## nodes and single- or double-quoted attribute values.
	## Multi-byte UTF-8 sequences are preserved untouched.
	escape : Str -> Str
	escape = |input| {
		bytes = Str.to_utf8(input)
		out = bytes.fold(
			List.with_capacity(List.len(bytes)),
			|acc, byte|
				match byte {
					'&' => acc.append('&').append('a').append('m').append('p').append(';')
					'<' => acc.append('&').append('l').append('t').append(';')
					'>' => acc.append('&').append('g').append('t').append(';')
					'"' => acc.append('&').append('q').append('u').append('o').append('t').append(';')
					'\'' => acc.append('&').append('#').append('3').append('9').append(';')
					_ => acc.append(byte)
				},
		)
		Str.from_utf8_lossy(out)
	}

	## Escape a value for a quoted HTML attribute.
	escape_attr : Str -> Str
	escape_attr = escape

	## Escape plain text into a checked `Html` value.
	text : Str -> Html
	text = |value| Html(escape(value))

	## Wrap trusted, already-escaped HTML markup without additional escaping.
	## Generated template modules use this for static markup chunks and
	## explicit `{{{ ... }}}` raw tags.
	raw : Str -> Html
	raw = |markup| Html(markup)

	## Concatenate two HTML fragments.
	append : Html, Html -> Html
	append = |Html(left), Html(right)| Html(Str.concat(left, right))

	## Concatenate a list of HTML fragments in order.
	concat : List(Html) -> Html
	concat = |parts| Html(Str.join_with(parts.map(to_str), ""))

	## Join a list of HTML fragments with a separator fragment.
	join : List(Html), Html -> Html
	join = |parts, separator| Html(Str.join_with(parts.map(to_str), to_str(separator)))

	## Render `body` when `condition` is `Bool.True`, otherwise `Html.empty`.
	when : Bool, Html -> Html
	when = |condition, body| if condition {
		body
	} else {
		empty
	}

	## Lazily render `make_body` only when `condition` is `Bool.True`.
	when_lazy : Bool, (() -> Html) -> Html
	when_lazy = |condition, make_body| if condition {
		make_body()
	} else {
		empty
	}

	## Map every item in a list to `Html` and concatenate the results.
	each : List(a), (a -> Html) -> Html
	each = |items, render_item| concat(items.map(render_item))

	## Construct an HTML attribute record.
	attr : Str, Str -> Attr
	attr = |name, value| { name, value }

	## Construct a paired HTML element `<tag ...attrs>...children</tag>`.
	## Tag and attribute names should be static HTML names; attribute values
	## are always HTML-escaped.
	element : Str, List(Attr), List(Html) -> Html
	element = |tag, attrs, children| {
		attrs_str = render_attrs(attrs)
		inner = to_str(concat(children))
		Html("<${tag}${attrs_str}>${inner}</${tag}>")
	}

	## Construct an HTML5 void element `<tag ...attrs>` (e.g., `br`, `img`, `meta`, `input`).
	void_element : Str, List(Attr) -> Html
	void_element = |tag, attrs| {
		attrs_str = render_attrs(attrs)
		Html("<${tag}${attrs_str}>")
	}

	## Check whether a URL is safe for `href`/`src` attributes.
	## Allows relative URLs (no scheme before `/`, `?`, or `#`) and
	## `http:`, `https:`, `mailto:`, `tel:` (case-insensitive).
	## Rejects `javascript:`, `vbscript:`, `data:`, and protocol-relative `//` URLs.
	is_safe_url : Str -> Bool
	is_safe_url = |url| {
		trimmed = trim_leading_ascii_controls(Str.to_utf8(url))
		match trimmed {
			[] => Bool.True
			['/', '/', ..] => Bool.False
			['/', ..] => Bool.True
			['#', ..] => Bool.True
			['?', ..] => Bool.True
			_ =>
				match extract_scheme(trimmed) {
					NoScheme => Bool.True
					Scheme(scheme) =>
						scheme == "http"
							or scheme == "https"
							or scheme == "mailto"
							or scheme == "tel"
				}
		}
	}

	## Return `url` if `is_safe_url(url)` is `Bool.True`, otherwise `""`.
	safe_url : Str -> Str
	safe_url = |url| if is_safe_url(url) {
		url
	} else {
		""
	}

	## Extract the rendered HTML as a `Str`.
	to_str : Html -> Str
	to_str = |Html(markup)| markup

	## Extract the rendered HTML as UTF-8 bytes.
	to_utf8 : Html -> List(U8)
	to_utf8 = |Html(markup)| Str.to_utf8(markup)

	## Check whether the rendered HTML is empty.
	is_empty : Html -> Bool
	is_empty = |Html(markup)| Str.is_empty(markup)

	## Encode a typed fragment as a Datastar patch, preserving each HTML line.
	patch : Html, Sse.EventOptions -> Sse.Event
	patch = |fragment, options| {
		markup = Str.join_with(Str.split_on(Str.join_with(to_str(fragment).split_on("\r\n"), "\n"), "\r"), "\n")
		elements = markup.split_on("\n").map(|line| "elements ${line}")
		Sse.Event.named_with("datastar-patch-elements", elements, options)
	}

	## Build a `Web.Response` with `content-type: text/html; charset=utf-8`.
	response : U16, Html -> Web.Response
	response = |status, doc| Web.html(status, to_str(doc))

	## Build a 200 OK HTML `Web.Response`.
	ok : Html -> Web.Response
	ok = |doc| Web.html(200, to_str(doc))

	## Typed text dynamic slot (HTML-escaped by the native bytecode VM).
	slot_text : Str -> Slot
	slot_text = |value| Slot("{\"t\":\"text\",\"v\":${Json.to_str(value)}}")

	## Typed already-escaped `Html` fragment slot.
	slot_html : Html -> Slot
	slot_html = |value| Slot("{\"t\":\"html\",\"v\":${Json.to_str(to_str(value))}}")

	## Explicit raw markup slot (used for `{{{ ... }}}` template tags).
	slot_raw : Str -> Slot
	slot_raw = |markup| Slot("{\"t\":\"html\",\"v\":${Json.to_str(markup)}}")

	## Conditional or inverted branch slot.
	slot_branch : Bool, List(Slot) -> Slot
	slot_branch = |cond, children| {
		flag = if cond {
			"true"
		} else {
			"false"
		}
		Slot("{\"t\":\"branch\",\"c\":${flag},\"s\":${encode_slots(children)}}")
	}

	## Lazy conditional branch slot: evaluates child slots only when `cond` is `Bool.True`.
	slot_branch_lazy : Bool, (() -> List(Slot)) -> Slot
	slot_branch_lazy = |cond, make_children| if cond {
		Slot("{\"t\":\"branch\",\"c\":true,\"s\":${encode_slots(make_children())}}")
	} else {
		Slot("{\"t\":\"branch\",\"c\":false,\"s\":[]}")
	}

	## List section slot mapping each item to its nested dynamic slots.
	slot_each : List(a), (a -> List(Slot)) -> Slot
	slot_each = |items, make_item_slots| {
		encoded_items = items.map(|item| encode_slots(make_item_slots(item)))
		Slot("{\"t\":\"each\",\"i\":[${Str.join_with(encoded_items, ",")}]}")
	}

	## Nested scope or fragment slot.
	slot_scope : List(Slot) -> Slot
	slot_scope = |children| Slot("{\"t\":\"scope\",\"s\":${encode_slots(children)}}")

	## Construct a checked `ViewPlan` value.
	view_plan : ViewPlan -> ViewPlan
	view_plan = |p| p

	## Serialize a list of typed slots to the native VM JSON array wire format.
	encode_slots : List(Slot) -> Str
	encode_slots = |slots| {
		parts = slots.map(|Slot(raw_json)| raw_json)
		"[${Str.join_with(parts, ",")}]"
	}

	## Serialize a `view.render` request payload (without embedded default bytecode).
	encode_render_request : ViewPlan -> Str
	encode_render_request = |plan| {
		dh = if Str.is_empty(plan.default_hash) {
			""
		} else {
			",\"default_hash\":${Json.to_str(plan.default_hash)}"
		}
		"{\"view\":${Json.to_str(plan.view)},\"entry\":${Json.to_str(plan.entry)},\"digest\":${Json.to_str(plan.digest)}${dh},\"slots\":${encode_slots(plan.slots)}}"
	}

	## Serialize a `view.register` request payload carrying the embedded default bytecode.
	encode_register_request : ViewPlan -> Str
	encode_register_request = |plan|
		"{\"view\":${Json.to_str(plan.view)},\"digest\":${Json.to_str(plan.digest)},\"bytecode\":${Json.to_str(plan.default_bytecode)}}"

	## Execute a checked `ViewPlan` natively through `Host.perform! "view.*"`.
	## Lazily registers the embedded compiled default bytecode on first render
	## and transparently serves validated dev-only atomic literal sidecars when
	## the structural/contract digest matches.
	render_plan! : ViewPlan => Try(Html, ViewError)
	render_plan! = |plan| {
		req_json = encode_render_request(plan)
		first = Host.perform!("view.render", req_json)
		if Str.starts_with(first, "{\"error\":\"view_not_registered") {
			reg_reply = Host.perform!("view.register", encode_register_request(plan))
			match parse_ok_or_error(reg_reply) {
				Err(e) => Err(e)
				Ok(_) => parse_render_reply(Host.perform!("view.render", req_json))
			}
		} else {
			parse_render_reply(first)
		}
	}

	## Execute a checked `ViewPlan` natively and extract its rendered HTML string.
	render_plan_str! : ViewPlan => Try(Str, ViewError)
	render_plan_str! = |plan| render_plan!(plan).map_ok(to_str)

	## Query native view registry status JSON (pass `""` for all views or a view name).
	view_status! : Str => Try(Str, ViewError)
	view_status! = |view_name| {
		payload = if Str.is_empty(view_name) {
			"{}"
		} else {
			"{\"view\":${Json.to_str(view_name)}}"
		}
		reply = Host.perform!("view.status", payload)
		parse_ok_or_error(reply)
	}

	## Request a dev-sidecar reload scan (no-op in production builds).
	view_reload! : Str => Try(Str, ViewError)
	view_reload! = |view_name| {
		payload = if Str.is_empty(view_name) {
			"{}"
		} else {
			"{\"view\":${Json.to_str(view_name)}}"
		}
		reply = Host.perform!("view.reload", payload)
		parse_ok_or_error(reply)
	}
}

RenderOkReply : {
	ok : {
		html : Str,
		source : Str,
		generation : U64,
		revision : U64,
		digest : Str,
	},
}

ErrorReply : { error : Str }

parse_ok_or_error : Str -> Try(Str, Html.ViewError)
parse_ok_or_error = |raw| {
	if Str.starts_with(raw, "{\"ok\":") {
		Ok(raw)
	} else {
		err_parsed : Try(ErrorReply, _)
		err_parsed = Json.parse(raw)
		match err_parsed {
			Ok(e) => Err(ViewFailed(e.error))
			Err(_) => Err(ViewFailed("unexpected view host reply: ${raw}"))
		}
	}
}

parse_render_reply : Str -> Try(Html, Html.ViewError)
parse_render_reply = |raw| {
	ok_parsed : Try(RenderOkReply, _)
	ok_parsed = Json.parse(raw)
	match ok_parsed {
		Ok(r) => Ok(Html.raw(r.ok.html))
		Err(_) => {
			err_parsed : Try(ErrorReply, _)
			err_parsed = Json.parse(raw)
			match err_parsed {
				Ok(e) => Err(ViewFailed(e.error))
				Err(_) => Err(ViewFailed("failed to decode view.render reply: ${raw}"))
			}
		}
	}
}

render_attrs : List(Html.Attr) -> Str
render_attrs = |attrs| {
	parts = attrs.map(
		|{ name, value }|
			if Str.is_empty(name) {
				""
			} else {
				" ${name}=\"${Html.escape_attr(value)}\""
			},
	)
	Str.join_with(parts, "")
}

trim_leading_ascii_controls : List(U8) -> List(U8)
trim_leading_ascii_controls = |bytes| {
	state = bytes.fold(
		{ skipping: Bool.True, out: List.with_capacity(List.len(bytes)) },
		|st, b|
			if st.skipping and b <= 32 {
				st
			} else {
				{ skipping: Bool.False, out: st.out.append(b) }
			},
	)
	state.out
}

SchemeCheck : [NoScheme, Scheme(Str)]

extract_scheme : List(U8) -> SchemeCheck
extract_scheme = |bytes| {
	init = { done: Bool.False, found: Bool.False, buf: List.with_capacity(16) }
	res = bytes.fold(
		init,
		|st, b|
			if st.done {
				st
			} else if b == ':' {
				{ done: Bool.True, found: Bool.True, buf: st.buf }
			} else if b == '/' or b == '?' or b == '#' {
				{ done: Bool.True, found: Bool.False, buf: st.buf }
			} else if b <= 32 {
				# Ignore embedded ASCII whitespace/control bytes when sniffing scheme (WHATWG URL)
				st
			} else {
				{ done: Bool.False, found: Bool.False, buf: st.buf.append(ascii_lower(b)) }
			},
	)
	if res.found {
		Scheme(Str.from_utf8_lossy(res.buf))
	} else {
		NoScheme
	}
}

ascii_lower : U8 -> U8
ascii_lower = |b| if b >= 'A' and b <= 'Z' {
	b + 32
} else {
	b
}

expect Html.escape("plain text") == "plain text"
expect Html.escape("<script>alert(\"x\" & 'y')</script>") == "&lt;script&gt;alert(&quot;x&quot; &amp; &#39;y&#39;)&lt;/script&gt;"
expect Html.escape("café — 100% <ok>") == "café — 100% &lt;ok&gt;"
expect Html.text("<b>hi</b>") == Html.raw("&lt;b&gt;hi&lt;/b&gt;")
expect Html.to_str(Html.concat([Html.raw("<p>"), Html.text("a & b"), Html.raw("</p>")])) == "<p>a &amp; b</p>"
expect Html.to_str(Html.join([Html.text("a"), Html.text("b"), Html.text("c")], Html.raw(", "))) == "a, b, c"
expect Html.to_str(Html.when(Bool.True, Html.text("yes"))) == "yes"
expect Html.to_str(Html.when(Bool.False, Html.text("no"))) == ""
expect Html.to_str(Html.when_lazy(Bool.True, || Html.text("<ok>"))) == "&lt;ok&gt;"
expect Html.to_str(Html.each(["a", "<b"], |item| Html.element("li", [], [Html.text(item)]))) == "<li>a</li><li>&lt;b</li>"
expect Html.to_str(Html.element("a", [Html.attr("href", "/search?q=\"a\"&b=1")], [Html.text("Go")])) == "<a href=\"/search?q=&quot;a&quot;&amp;b=1\">Go</a>"
expect Html.to_str(Html.void_element("input", [Html.attr("type", "text"), Html.attr("value", "a'b")])) == "<input type=\"text\" value=\"a&#39;b\">"
expect Html.is_safe_url("/dishes/42") == Bool.True
expect Html.is_safe_url("https://example.com/menu") == Bool.True
expect Html.is_safe_url("HTTPS://example.com") == Bool.True
expect Html.is_safe_url("mailto:chef@example.com") == Bool.True
expect Html.is_safe_url("relative/path.html") == Bool.True
expect Html.is_safe_url("#section") == Bool.True
expect Html.is_safe_url("javascript:alert(1)") == Bool.False
expect Html.is_safe_url("  JaVa\tScRiPt:alert(1)") == Bool.False
expect Html.is_safe_url("data:text/html,<script>alert(1)</script>") == Bool.False
expect Html.is_safe_url("//evil.example/x") == Bool.False
expect Html.safe_url("javascript:alert(1)") == ""
expect Html.safe_url("/ok") == "/ok"
expect Html.is_empty(Html.empty) == Bool.True
expect Html.is_empty(Html.text("x")) == Bool.False
expect
	match Html.ok(Html.text("<ok>")) {
		Buffered(msg) =>
			msg.status == 200
				and msg.headers == [{ name: "content-type", value: "text/html; charset=utf-8" }]
				and msg.body == Str.to_utf8("&lt;ok&gt;")
		_ => Bool.False
	}
expect
	match Html.response(201, Html.text("created")) {
		Buffered(msg) => msg.status == 201 and msg.body == Str.to_utf8("created")
		_ => Bool.False
	}
expect
	Html.encode_slots([
		Html.slot_text("a < b"),
		Html.slot_html(Html.element("b", [], [Html.text("hi & bye")])),
		Html.slot_branch_lazy(Bool.True, || [Html.slot_text("yes")]),
		Html.slot_branch_lazy(Bool.False, || [Html.slot_text("no")]),
		Html.slot_each(["x", "y"], |item| [Html.slot_text(item)]),
		Html.slot_scope([Html.slot_raw("<i>ok</i>")]),
	])
		== "[{\"t\":\"text\",\"v\":\"a < b\"},{\"t\":\"html\",\"v\":\"<b>hi &amp; bye</b>\"},{\"t\":\"branch\",\"c\":true,\"s\":[{\"t\":\"text\",\"v\":\"yes\"}]},{\"t\":\"branch\",\"c\":false,\"s\":[]},{\"t\":\"each\",\"i\":[[{\"t\":\"text\",\"v\":\"x\"}],[{\"t\":\"text\",\"v\":\"y\"}]]},{\"t\":\"scope\",\"s\":[{\"t\":\"html\",\"v\":\"<i>ok</i>\"}]}]"
expect
	Html.encode_render_request(
		Html.view_plan({
			view: "Menu",
			entry: "__main__",
			digest: "abc123",
			default_hash: "def456",
			default_bytecode: "UkZWVw==",
			slots: [Html.slot_text("Hi")],
		}),
	)
		== "{\"view\":\"Menu\",\"entry\":\"__main__\",\"digest\":\"abc123\",\"default_hash\":\"def456\",\"slots\":[{\"t\":\"text\",\"v\":\"Hi\"}]}"
expect
	Html.encode_register_request(
		Html.view_plan({
			view: "Menu",
			entry: "__main__",
			digest: "abc123",
			default_hash: "def456",
			default_bytecode: "UkZWVw==",
			slots: [],
		}),
	)
		== "{\"view\":\"Menu\",\"digest\":\"abc123\",\"bytecode\":\"UkZWVw==\"}"
expect
	parse_render_reply("{\"ok\":{\"html\":\"<h1>Hi</h1>\",\"source\":\"default\",\"generation\":0,\"revision\":0,\"digest\":\"abc\"}}")
		== Ok(Html.raw("<h1>Hi</h1>"))
expect
	parse_render_reply("{\"error\":\"render_failed: boom\"}")
		== Err(ViewFailed("render_failed: boom"))
