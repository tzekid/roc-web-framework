app [Context, program] { pf: platform "../../../platform/main.roc" }

import pf.Effects
import pf.Host
import pf.Inbound
import pf.Settings
import pf.Upload
import pf.Web

Context : {
	obs_root : Str,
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
	obs_root = env_get!("INBOUND_OBS_ROOT") ? |_| InitFailed("INBOUND_OBS_ROOT must be set")
	Ok({ obs_root: obs_root })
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
		if h.name.caseless_ascii_equals("x-roc-web-inbound-handle") {
			$count = $count + 1
		}
	}
	$count
}

write_marker! : Str, Str, Str => {}
write_marker! = |root, name, content| {
	_ = Effects.fs_write_text!({
		root,
		path: name,
		content,
		max_bytes: 1048576,
		create_dirs: Bool.True,
		overwrite: Bool.True,
		sync: Bool.False,
	})
	{}
}

read_marker! : Str, Str => Try(Str, [Missing])
read_marker! = |root, name| {
	res = Effects.fs_read_text!({
		root,
		path: name,
		max_bytes: 1048576,
	}) ? |_| Missing
	Ok(res.content)
}

inbound_err_str : Inbound.Error -> Str
inbound_err_str = |err| match err {
	NotStreaming => "not streaming"
	StreamFailed(msg) => msg
}

read_err_tag : Inbound.ReadErr -> Str
read_err_tag = |err| match err {
	TooLarge({ limit_bytes, received_at_least }) =>
		"too_large:${limit_bytes.to_str()}:${received_at_least.to_str()}"
	Canceled(msg) => "canceled:${msg}"
	TimedOut => "timeout"
	Expired => "expired"
	Closed => "closed"
	ReadFailed(msg) => "failed:${msg}"
}

stream_loop! : Inbound.Reader, Str, Str, Bool, U64, List(U8), Str => Try({ chunks : U64, bytes : List(U8), first_hex : Str, early : Bool }, Inbound.ReadErr)
stream_loop! = |reader, obs_root, req_id, early, chunks_seen, acc, first_hex| {
	match Inbound.Reader.read!(reader) {
		Ok(Chunk(chunk)) => {
			next_chunks = chunks_seen + 1
			next_first = if next_chunks == 1 {
				hex = Host.hex!(chunk)
				if !req_id.is_empty() {
					# Observable side-effect executed on chunk 1 BEFORE chunk 2 is sent!
					write_marker!(obs_root, "chunk1-${req_id}.txt", "${chunk.len().to_str()}:${hex}")
				}
				hex
			} else {
				first_hex
			}
			next_acc = acc.concat(chunk)
			if early and next_chunks == 1 {
				return Ok({ chunks: next_chunks, bytes: next_acc, first_hex: next_first, early: Bool.True })
			}
			stream_loop!(reader, obs_root, req_id, early, next_chunks, next_acc, next_first)
		}
		Ok(End) => {
			# Verify repeatable End semantics once EOF is reached.
			match Inbound.Reader.read!(reader) {
				Ok(End) => Ok({ chunks: chunks_seen, bytes: acc, first_hex, early: Bool.False })
				Ok(Chunk(_)) => Err(ReadFailed("unexpected chunk after EOF"))
				Err(e) => Err(e)
			}
		}
		Err(err) => {
			if !req_id.is_empty() {
				write_marker!(obs_root, "err-${req_id}.txt", read_err_tag(err))
			}
			Err(err)
		}
	}
}

respond! : Web.Request, Context => Try(Web.Response, [RequestFailed(Str)])
respond! = |req, ctx| {
	{ path, query } = split_target(req.target)

	if req.method == "GET" and path == "/health" {
		return Ok(Web.text(200, "ok"))
	}

	if req.method == "GET" and path == "/inbound-stats" {
		st = Inbound.stats!() ? |e| RequestFailed(inbound_err_str(e))
		return Ok(Web.json(200, Json.to_str(st)))
	}

	if req.method == "GET" and path == "/observed" {
		id = query_param(query, "id") ? |_| RequestFailed("missing id")
		kind = match query_param(query, "kind") {
			Ok(k) => k
			Err(NotFound) => "chunk1"
		}
		match read_marker!(ctx.obs_root, "${kind}-${id}.txt") {
			Ok(val) => return Ok(Web.json(200, Json.to_str({ found: Bool.True, value: val })))
			Err(Missing) => return Ok(Web.json(200, Json.to_str({ found: Bool.False, value: "" })))
		}
	}

	if path == "/spoof" {
		opened_not_streaming = match Inbound.open(req) {
			Err(NotStreaming) => Bool.True
			Ok(_) => Bool.False
		}
		reserved_count = count_reserved_headers(req.headers)
		return Ok(
			Web.json(
				200,
				Json.to_str(
					{
						reserved_header_count: reserved_count,
						opened_not_streaming,
						body_len: req.body.len(),
					},
				),
			),
		)
	}

	if req.method == "GET" and path == "/probe-token" {
		tok = query_param(query, "token") ? |_| RequestFailed("missing token")
		raw = Host.perform!("inbound.read_chunk", Json.to_str({ handle: tok, max_chunk_bytes: 16.U64 }))
		expired = raw.contains("not_found:")
		return Ok(Web.json(200, Json.to_str({ expired, raw })))
	}

	if req.method == "POST" and path == "/echo" {
		return Ok(Web.bytes(200, "application/octet-stream", req.body))
	}

	if req.method == "POST" and path == "/upload" {
		match Upload.inspect!(req) {
			Ok(info) =>
				return Ok(
					Web.json(
						200,
						Json.to_str(
							{
								mode: info.mode,
								total_bytes: info.total_bytes,
								part_count: info.parts.len(),
								req_body_len: req.body.len(),
							},
						),
					),
				)
			Err(_) => return Ok(Web.text(400, "not staged"))
		}
	}

	if req.method == "POST" and path == "/stream-in" {
		req_id = match query_param(query, "id") {
			Ok(v) => v
			Err(NotFound) => ""
		}
		early = match query_param(query, "early") {
			Ok("1") => Bool.True
			_ => Bool.False
		}
		reader0 = Inbound.open(req) ? |_| RequestFailed("route not configured as inbound stream")
		reader1 = match query_param(query, "limit") {
			Ok(s) => match U64.from_str(s) {
				Ok(n) => reader0.with_limit(n)
				Err(_) => reader0
			}
			Err(NotFound) => reader0
		}
		reader2 = match query_param(query, "chunk") {
			Ok(s) => match U64.from_str(s) {
				Ok(n) => reader1.with_chunk_bytes(n)
				Err(_) => reader1
			}
			Err(NotFound) => reader1
		}
		reader = match query_param(query, "timeout_ms") {
			Ok(s) => match U64.from_str(s) {
				Ok(n) => reader2.with_timeout_ms(n)
				Err(_) => reader2
			}
			Err(NotFound) => reader2
		}

		tok = Web.header(req, "x-roc-web-inbound-handle") ?? ""
		match stream_loop!(reader, ctx.obs_root, req_id, early, 0, [], "") {
			Ok(done) => {
				status = if done.early { 201 } else { 200 }
				payload_hex = Host.hex!(done.bytes)
				digest = Host.digest!(payload_hex)
				return Ok(
					Web.json(
						status,
						Json.to_str(
							{
								req_body_len: req.body.len(),
								chunks: done.chunks,
								total_bytes: done.bytes.len(),
								first_chunk_hex: done.first_hex,
								payload_hex_sha256: digest,
								early: done.early,
								token: tok,
							},
						),
					),
				)
			}
			Err(TooLarge({ limit_bytes, received_at_least })) =>
				return Ok(
					Web.json(
						413,
						Json.to_str({ error: "too_large", limit_bytes, received_at_least }),
					),
				)
			Err(TimedOut) =>
				return Ok(Web.json(408, Json.to_str({ error: "timeout" })))
			Err(Canceled(reason)) =>
				return Ok(Web.json(499, Json.to_str({ error: "canceled", reason })))
			Err(other) =>
				return Ok(Web.json(500, Json.to_str({ error: read_err_tag(other) })))
		}
	}

	Ok(Web.text(404, "not found"))
}
