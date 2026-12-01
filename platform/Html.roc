## Checked, escaped HTML construction and serialization.
##
## `Html` is an opaque type: plain strings cannot be treated as HTML without
## passing through `Html.text` (which HTML-escapes them) or explicitly opting
## into trusted markup via `Html.raw`.
Html :: [Html(Str)].{

	## An HTML element attribute. Values are always HTML-escaped when rendered.
	Attr : { name : Str, value : Str }

	## Structural HTTP response shape compatible with `Web.Response`.
	Response : {
		status : U16,
		headers : List({ name : Str, value : Str }),
		body : List(U8),
	}

	## Canonical Content-Type header value for UTF-8 HTML responses.
	content_type : Str
	content_type = "text/html; charset=utf-8"

	## Structural equality for tests and pure response assertions.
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

	## Extract the rendered HTML as UTF-8 bytes for HTTP responses.
	to_utf8 : Html -> List(U8)
	to_utf8 = |Html(markup)| Str.to_utf8(markup)

	## Check whether the rendered HTML is empty.
	is_empty : Html -> Bool
	is_empty = |Html(markup)| Str.is_empty(markup)

	## Build an HTTP response with `content-type: text/html; charset=utf-8`.
	response : U16, Html -> Response
	response = |status, doc| {
		status,
		headers: [{ name: "content-type", value: content_type }],
		body: to_utf8(doc),
	}

	## Build a 200 OK HTML HTTP response.
	ok : Html -> Response
	ok = |doc| response(200, doc)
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
expect Html.ok(Html.text("<ok>")) == {
	status: 200,
	headers: [{ name: "content-type", value: "text/html; charset=utf-8" }],
	body: Str.to_utf8("&lt;ok&gt;"),
}
