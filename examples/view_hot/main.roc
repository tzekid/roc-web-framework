app [Context, program] { pf: platform "../../platform/main.roc" }

import pf.Host
import pf.Html
import pf.Security
import pf.Web
import generated/Board

CardRecord : {
	id : U64,
	title : Str,
	summary : Str,
	tag : Str,
	urgent : Bool,
}

Context : {
	boot_token : Str,
	title : Str,
	cards : List(CardRecord),
}

program = { init!, respond!, shutdown! }

init! : () => Try(Context, [InitFailed(Str)])
init! = || {
	token = Security.token!()
	Host.log!("VIEW_HOT_INIT ${token}")
	Ok({
		boot_token: token,
		title: "Live Board & <Status>",
		cards: [
			{
				id: 1,
				title: "Live Board <script>alert(\"xss\")</script>",
				summary: "User text matching static literal 'Live Board' & \"quotes\"",
				tag: "core",
				urgent: Bool.True,
			},
			{
				id: 2,
				title: "Fragment 'Slot' Check",
				summary: "Nested slots stay escaped & intact",
				tag: "views",
				urgent: Bool.False,
			},
		],
	})
}

shutdown! : Context => {}
shutdown! = |_ctx| {}

board_ctx : Context -> Board.Ctx
board_ctx = |ctx| {
	title: ctx.title,
	boot_token: ctx.boot_token,
	banner: Html.element("strong", [Html.attr("data-kind", "trusted")], [Html.text("Checked & <Escaped> Fragment")]),
	show_tip: Bool.True,
	cards: ctx.cards,
}

respond! : Web.Request, Context => Try(Web.Response, [RequestFailed(Str)])
respond! = |req, ctx| {
	path = match req.target.split_first("?") {
		Ok({ before, .. }) => before
		Err(NotFound) => req.target
	}
	match (req.method, path) {
		("GET", "/") => {
			page = Board.render!(board_ctx(ctx)) ? |ViewFailed(msg)| RequestFailed(msg)
			Ok(Html.ok(page))
		}
		("GET", "/pure") => {
			Ok(Html.ok(Board.render(board_ctx(ctx))))
		}
		("GET", "/card/1") => {
			match ctx.cards.find_first(|c| c.id == 1) {
				Ok(card) => {
					frag = Board.CardRow.fragment!(card) ? |ViewFailed(msg)| RequestFailed(msg)
					Ok(Html.ok(frag))
				}
				Err(_) => Ok(Web.text(404, "Card not found"))
			}
		}
		("GET", "/context") => {
			Ok(Web.text(200, ctx.boot_token))
		}
		("GET", "/status") => {
			st = Html.view_status!("") ? |ViewFailed(msg)| RequestFailed(msg)
			Ok(Web.bytes(200, "application/json", Str.to_utf8(st)))
		}
		_ => Ok(Web.text(404, "Not found"))
	}
}

sample_ctx : Context
sample_ctx = {
	boot_token: "test-token-001",
	title: "Live Board & <Status>",
	cards: [
		{
			id: 1,
			title: "Live Board <script>alert(\"xss\")</script>",
			summary: "User text matching static literal 'Live Board' & \"quotes\"",
			tag: "core",
			urgent: Bool.True,
		},
		{
			id: 2,
			title: "Fragment 'Slot' Check",
			summary: "Nested slots stay escaped & intact",
			tag: "views",
			urgent: Bool.False,
		},
	],
}

pure_html = Board.render_str(board_ctx(sample_ctx))

expect Str.contains(pure_html, "<h1 id=\"page-title\">Live Board &amp; &lt;Status&gt;</h1>") == Bool.True
expect Str.contains(pure_html, "<strong data-kind=\"trusted\">Checked &amp; &lt;Escaped&gt; Fragment</strong>") == Bool.True
expect Str.contains(pure_html, "<h2>Live Board &lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt;</h2>") == Bool.True
expect Str.contains(pure_html, "<em class=\"urgent\">URGENT</em>") == Bool.True
expect Board.CardRow.fragment_str({ id: 2, title: "A < B", summary: "C & D", tag: "t", urgent: Bool.False }) == "<li class=\"card\" id=\"card-2\"><h2>A &lt; B</h2><p>C &amp; D</p><span class=\"badge\">t</span></li>"
expect Board.view_name == "Board"
expect Str.count_utf8_bytes(Board.structural_digest) == 64
expect !Str.is_empty(Board.default_bytecode)
