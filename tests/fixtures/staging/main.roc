app [Context, program] { pf: platform "../../../platform/main.roc" }

import pf.Host
import pf.Security
import pf.Settings
import pf.Upload
import pf.Web

Context : {
	files_root : Str,
	auth_header : Str,
}

EnvReply : { ok : { found : Bool, value : Str } }

program = { init!, respond!, shutdown! }

env_get! : Str => Try(Str, [NotSet])
env_get! = |name| {
	raw = Host.perform!("env.get", Json.to_str({ name: name }))
	decoded : Try(EnvReply, _)
	decoded = Json.parse(raw)
	match decoded {
		Ok(r) if r.ok.found and !r.ok.value.is_empty() => Ok(r.ok.value)
		_ => Err(NotSet)
	}
}

init! : () => Try(Context, [InitFailed(Str)])
init! = || {
	Settings.configure!({ ..Settings.defaults, body_bytes: 32768 })?
	files_root = env_get!("ROC_WEB_FILES") ? |_| InitFailed("ROC_WEB_FILES must be set")
	auth_header = match env_get!("STAGING_AUTH") {
		Ok(v) => v
		Err(NotSet) => "Bearer staging-secret"
	}
	Ok({ files_root, auth_header })
}

shutdown! : Context => {}
shutdown! = |_ctx| {}

split_target : Str -> { path : Str, query : Str }
split_target = |target| match target.split_first("?") {
	Ok({ before, after }) => { path: before, query: after }
	Err(NotFound) => { path: target, query: "" }
}

query_param : Str, Str -> Try(Str, [NotFound])
query_param = |query, key| {
	if query.is_empty() {
		return Err(NotFound)
	}
	prefix = "${key}="
	for pair in query.split_on("&") {
		if pair.starts_with(prefix) {
			return Ok(pair.drop_prefix(prefix))
		}
	}
	Err(NotFound)
}

count_reserved_headers : List(Web.Header) -> U64
count_reserved_headers = |headers| {
	var $count = 0.U64
	for h in headers {
		if h.name.caseless_ascii_equals("x-roc-web-upload-handle") {
			$count = $count + 1
		}
	}
	$count
}

authorized! : Web.Request, Context => Bool
authorized! = |req, ctx| {
	supplied = Web.header(req, "authorization") ?? ""
	Security.matches!(ctx.auth_header, supplied)
}

respond! : Web.Request, Context => Try(Web.Response, [RequestFailed(Str)])
respond! = |req, ctx| {
	{ path, query } = split_target(req.target)

	if req.method == "GET" and path == "/health" {
		return Ok(Web.text(200, "ok"))
	}

	if req.method == "GET" and path == "/stats" {
		stats = Upload.stats!() ? |e| RequestFailed(upload_err_str(e))
		return Ok(Web.json(200, Json.to_str(stats)))
	}

	if path == "/spoof" {
		inspected_not_staged = match Upload.inspect!(req) {
			Err(NotStaged) => Bool.True
			_ => Bool.False
		}
		reserved_count = count_reserved_headers(req.headers)
		return Ok(
			Web.json(
				200,
				Json.to_str(
					{
						reserved_header_count: reserved_count,
						inspected_not_staged,
						body_len: req.body.len(),
					},
				),
			),
		)
	}

	if req.method == "POST" and path == "/echo" {
		return Ok(Web.bytes(200, "application/octet-stream", req.body))
	}

	if req.method == "GET" and path == "/probe-token" {
		tok = query_param(query, "token") ? |_| RequestFailed("missing token query parameter")
		raw = Host.perform!("upload.inspect", Json.to_str({ handle: tok }))
		if raw.starts_with("{\"ok\":") {
			return Ok(Web.json(200, raw))
		}
		return Ok(Web.json(404, raw))
	}

	if (req.method == "GET" or req.method == "HEAD") and path.starts_with("/files/") {
		if !authorized!(req, ctx) {
			return Ok(Web.text(401, "Unauthorized"))
		}
		rel = path.drop_prefix("/files/")
		return Ok(Web.file(rel))
	}

	if (req.method == "POST" or req.method == "PUT" or req.method == "PATCH") and path == "/upload" {
		return handle_upload!(req, ctx, query)
	}

	Ok(Web.text(404, "Not found"))
}

upload_err_str : Upload.Error -> Str
upload_err_str = |err| match err {
	NotStaged => "not_staged"
	UploadFailed(msg) => msg
}

handle_upload! : Web.Request, Context, Str => Try(Web.Response, [RequestFailed(Str)])
handle_upload! = |req, ctx, query| {
	if !authorized!(req, ctx) {
		return Ok(Web.text(403, "Forbidden"))
	}

	reserved_count = count_reserved_headers(req.headers)
	observed_handle = Web.header(req, "x-roc-web-upload-handle") ?? ""
	info = match Upload.inspect!(req) {
		Ok(i) => i
		Err(NotStaged) => return Ok(Web.text(400, "Not staged"))
		Err(UploadFailed(msg)) => return Ok(Web.text(500, msg))
	}

	action = query_param(query, "action") ?? "publish"

	if action == "escape" {
		part_idx = match query_param(query, "part") {
			Ok(s) => U64.from_str(s) ?? 0
			Err(_) => 0
		}
		return match Upload.publish!(req, part_idx, ctx.files_root, "../escape.bin") {
			Ok(_) => Ok(Web.text(500, "unexpected escape success"))
			Err(e) => Ok(Web.json(403, Json.to_str({ error: upload_err_str(e) })))
		}
	}

	if action == "inspect-only" {
		return Ok(
			Web.json(
				200,
				Json.to_str(
					{
						body_len: req.body.len(),
						reserved_header_count: reserved_count,
						observed_handle,
						info,
					},
				),
			),
		)
	}

	if action == "discard-all" {
		var $discarded = 0.U64
		for p in info.parts {
			if p.kind == "file" or p.kind == "raw" {
				match Upload.discard!(req, p.index) {
					Ok({}) => {
						$discarded = $discarded + 1
					}
					Err(e) => return Ok(Web.json(409, Json.to_str({ error: upload_err_str(e) })))
				}
			}
		}
		return Ok(
			Web.json(
				200,
				Json.to_str(
					{
						body_len: req.body.len(),
						reserved_header_count: reserved_count,
						observed_handle,
						discarded: $discarded,
						info,
					},
				),
			),
		)
	}

	dest = match query_param(query, "dest") {
		Ok(d) if !d.is_empty() => d
		_ => return Ok(Web.text(400, "missing dest query parameter"))
	}

	part_idx = match query_param(query, "part") {
		Ok(s) => U64.from_str(s) ?? 0
		Err(_) => 0
	}

	published = match Upload.publish!(req, part_idx, ctx.files_root, dest) {
		Ok(p) => p
		Err(UploadFailed(msg)) => {
			status : U16
			status = if msg.starts_with("already_exists:") or msg.starts_with("already_consumed:") {
				409
			} else if msg.starts_with("path_escape:") {
				403
			} else if msg.starts_with("not_found:") {
				404
			} else {
				400
			}
			return Ok(Web.json(status, Json.to_str({ error: msg })))
		}
		Err(NotStaged) => return Ok(Web.text(400, "Not staged"))
	}

	double_publish_error = match query_param(query, "double_publish") {
		Ok("1") => match Upload.publish!(req, part_idx, ctx.files_root, "dup-${dest}") {
			Ok(_) => "unexpected_second_publish"
			Err(e) => upload_err_str(e)
		}
		_ => ""
	}

	discarded_ok = match query_param(query, "discard_part") {
		Ok(s) => {
			dp = U64.from_str(s) ?? 999999
			match Upload.discard!(req, dp) {
				Ok({}) => Bool.True
				Err(_) => Bool.False
			}
		}
		Err(_) => Bool.False
	}

	Ok(
		Web.json(
			200,
			Json.to_str(
				{
					body_len: req.body.len(),
					reserved_header_count: reserved_count,
					observed_handle,
					info,
					published,
					double_publish_error,
					discarded_ok,
				},
			),
		),
	)
}
