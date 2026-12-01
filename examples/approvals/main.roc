app [Context, program] { pf: platform "../../platform/main.roc" }
import pf.Web
import pf.Host
import pf.Html
import pf.Security
import pf.MultipartFormData
import pf.Live
import generated/Database
import "screen.css" as stylesheet : Str
import "live.js" as live_js : Str

Context : { editor : Str, reader : Str, csrf : Str }

Cursor : { epoch : Str, revision : I64 }

Row : { id : Str, title : Str }

ListResult : { ok : { rows : List(Row), cursor : Cursor } }

Feed : { ok : { status : Str, events : List({ revision : I64 }), next_cursor : Cursor } }

Token : { ok : { found : Bool, value : Str } }

program = { init!, respond!, shutdown! }

setting! : Str => Try(Str, [InitFailed(Str)])
setting! = |name| {
	raw = Host.perform!(
		"env.get",
		Json.to_str(
			{ name: name },
		),
	)
	decoded : Try(Token, _)
	decoded = Json.parse(raw)
	match decoded {
		Ok(v) if v.ok.found and !v.ok.value.is_empty() => Ok(v.ok.value)
		_ => Err(InitFailed("Set ${name} to the complete Authorization header for this role."))
	}
}

init! : () => Try(Context, [InitFailed(Str)])
init! = || {
	editor = setting!("APPROVALS_EDITOR_AUTH")?
	reader = setting!("APPROVALS_READER_AUTH")?
	if Security.matches!(editor, reader) {
		return Err(InitFailed("Use separate editor and reader credentials."))
	}
	Database.open!()?
	Ok({ editor, reader, csrf: Security.token!() })
}

shutdown! : Context => {}
shutdown! = |_ctx| {}

respond! : Web.Request, Context => Try(Web.Response, [RequestFailed(Str)])
respond! = |req, ctx| {
	path = match req.target.split_first("?") {
		Ok({ before, .. }) => before
		Err(NotFound) => req.target
	}
	if path == "/style.css" {
		return Ok(Web.bytes(200, "text/css", stylesheet.to_utf8()))
	}
	if path == "/live.js" {
		return Ok(Web.bytes(200, "text/javascript", live_js.to_utf8()))
	}
	auth = Web.header(req, "authorization") ?? ""
	editor = Security.matches!(ctx.editor, auth)
	if !editor and !Security.matches!(ctx.reader, auth) {
		return Ok(Web.with_header(Web.text(401, "Sign in to the approval queue."), "www-authenticate", "Basic realm=\"Approvals\", charset=\"UTF-8\""))
	}
	response = match (req.method, path) {
		("GET", "/") => page!(editor, ctx, "", "", 200)?
		("POST", "/approvals") => if editor {
			create!(req, ctx)?
		} else {
			Web.text(403, "Editor access required")
		}
		("GET", "/events") => changes!(req, editor, Bool.False)?
		("GET", "/patches") => changes!(req, editor, Bool.True)?
		("GET", _) => if path.starts_with("/attachments/") {
			if editor {
				attachment!(path.drop_prefix("/attachments/"))?
			} else {
				Web.text(403, "Editor access required")
			}
		} else {
			Web.text(404, "Not found")
		}
		_ => Web.text(405, "Method not allowed")
	}
	Ok(Web.with_header(response, "cache-control", "private, no-store"))
}

rows! : () => Try(ListResult, [RequestFailed(Str)])
rows! = || {
	json = Host.perform!("db.query", Json.to_str({ sql: "SELECT id,title FROM approvals ORDER BY rowid DESC LIMIT 100" }))
	Json.parse(json).map_err(|_| RequestFailed("Approval query failed"))
}

page! : Bool, Context, Str, Str, U16 => Try(Web.Response, [RequestFailed(Str)])
page! = |editor, ctx, title, message, status| {
	snapshot = rows!()?
	queue = queue_fragment(snapshot, editor)
	form = if editor {
		key = Security.token!()
		"<form action=\"/approvals\" method=\"post\" enctype=\"multipart/form-data\"><h2>New request</h2><input type=\"hidden\" name=\"csrf\" value=\"${ctx.csrf}\"><input type=\"hidden\" name=\"key\" value=\"${key}\"><label>Title<input name=\"title\" value=\"${Html.escape_attr(title)}\" maxlength=\"160\" required></label><label>Attachment<input type=\"file\" name=\"attachment\" required></label><button>Create request</button></form>"
	} else {
		""
	}
	warning = if message.is_empty() {
		""
	} else {
		"<p role=\"alert\">${Html.escape(message)}</p>"
	}
	Ok(Web.html(status, "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width, initial-scale=1\"><title>Approval queue</title><link rel=\"stylesheet\" href=\"/style.css\"><script src=\"/live.js\" defer></script></head><body><main><h1>Approval queue</h1>${warning}${form}${Html.to_str(queue)}</main></body></html>"))
}

queue_fragment : ListResult, Bool -> Html
queue_fragment = |snapshot, editor| {
	cursor = "${snapshot.ok.cursor.epoch}:${snapshot.ok.cursor.revision.to_str()}"
	entries = snapshot.ok.rows.map(
		|row| {
			link = if editor {
				"<a href=\"/attachments/${Html.escape_attr(row.id)}\">Download attachment</a>"
			} else {
				""
			}
			"<li><span>${Html.escape(row.title)}</span>${link}</li>"
		},
	)
	list = if entries.is_empty() {
		"<p>No requests yet.</p>"
	} else {
		"<ul>${Str.join_with(entries, "")}</ul>"
	}
	Html.raw("<section id=\"queue\" data-cursor=\"${Html.escape_attr(cursor)}\"><h2>Requests</h2>${list}</section>")
}

part : List(MultipartFormData.FormData), Str -> List(U8)
part = |parts, name| match parts.find_first(|p| Str.from_utf8_lossy(p.disposition).contains("name=\"${name}\"")) {
	Ok(item) => item.data
	Err(_) => []
}

create! : Web.Request, Context => Try(Web.Response, [RequestFailed(Str)])
create! = |req, ctx| {
	fields = match MultipartFormData.parse_multipart_form_data({ headers: req.headers, body: req.body }) {
		Ok(parts) => parts
		Err(_) => return Ok(Web.text(400, "Expected a multipart form"))
	}
	csrf = Str.from_utf8_lossy(part(fields, "csrf"))
	if !Security.matches!(csrf, ctx.csrf) {
		return Ok(Web.text(403, "Form token expired. Reload the page."))
	}
	title = Str.from_utf8_lossy(part(fields, "title")).trim()
	key = Str.from_utf8_lossy(part(fields, "key"))
	file = part(fields, "attachment")
	valid_key = key.to_utf8().all(|b| (b >= 48 and b <= 57) or (b >= 97 and b <= 102))
	if key.count_utf8_bytes() != 32 or !valid_key {
		return Ok(Web.text(400, "Invalid request key"))
	}
	if title.is_empty() or title.count_utf8_bytes() > 160 or file.is_empty() or file.len() > 262144 {
		return page!(Bool.True, ctx, title, "Enter a title of up to 160 UTF-8 bytes and attach a file of 1–262144 bytes.", 422)
	}
	command = {
		statements: [{ sql: "INSERT INTO approvals(id,title,attachment) VALUES(:id,:title,unhex(:data))", params: { id: key, title, data: Security.hex!(file) } }],
		idempotency: { scope: "editor/create", key },
		events: [{ stream: "approvals", type: "created", entity_id: key, payload: { id: key } }],
	}
	reply = Host.perform!("db.command", Json.to_str(command))
	if reply.starts_with("{\"ok\":") {
		Ok(Web.redirect("/"))
	}
	else if reply.contains("conflict") or reply.contains("digest") {
		Ok(Web.text(409, "This key was already used for a different request"))
	}
	else {
		Err(RequestFailed("Approval write failed"))
	}
}

attachment! : Str => Try(Web.Response, [RequestFailed(Str)])
attachment! = |id| {
	raw = Host.perform!("db.query", Json.to_str({ sql: "SELECT hex(attachment) AS bytes FROM approvals WHERE id=:id", params: { id: id } }))
	data : Try({ ok : { rows : List({ bytes : Str }) } }, _)
	data = Json.parse(raw)
	parsed = data ? |_| RequestFailed("Attachment query failed")
	match parsed.ok.rows {
		[one] => {
			bytes = Security.unhex!(one.bytes) ? |_| RequestFailed("Invalid stored attachment")
			Ok(Web.with_header(Web.bytes(200, "application/octet-stream", bytes), "content-disposition", "attachment; filename=\"attachment.bin\""))
		}
		_ => Ok(Web.text(404, "Attachment not found"))
	}
}

changes! : Web.Request, Bool, Bool => Try(Web.Response, [RequestFailed(Str)])
changes! = |req, editor, patches| {
	raw = Web.header(req, "last-event-id") ?? match req.target.split_first("?after=") {
		Ok({ after, .. }) => after
		Err(NotFound) => ""
	}
	cur = match raw.split_first(":") {
		Ok({ before, after }) => { epoch: before, revision: I64.from_str(after) ?? 0 }
		Err(NotFound) => { epoch: "", revision: 0.I64 }
	}
	if patches {
		Ok(
			Web.stream(
				Live.revisions_with!(
					"approvals",
					cur,
					|| Bool.True,
					|_status, options| {
						rows = rows!().map_err(|_| FeedFailed)?
						Ok(Html.patch(queue_fragment(rows, editor), options))
					},
				),
			),
		)
	} else {
		Ok(Web.stream(Live.revisions!("approvals", cur, || Bool.True)))
	}
}
