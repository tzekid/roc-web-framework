app [Context, program] { pf: platform "../../../platform/main.roc" }

import pf.Effects
import pf.Host
import pf.Settings
import pf.Upload
import pf.Web

Context : {
	files_root : Str,
}

program = { init!, respond!, shutdown! }

init! : () => Try(Context, [InitFailed(Str)])
init! = || {
	Settings.configure!({ ..Settings.defaults, body_bytes: 262144 })?
	env_val = Effects.env_get!("ROC_WEB_FILES") ? |e| InitFailed(Effects.error_to_str(e))
	match env_val {
		Some(v) if !v.is_empty() => Ok({ files_root: v })
		_ => Err(InitFailed("ROC_WEB_FILES must be set"))
	}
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

query_u64 : Str, Str, U64 -> U64
query_u64 = |query, key, fallback| match query_param(query, key) {
	Ok(s) => U64.from_str(s) ?? fallback
	Err(NotFound) => fallback
}

# Deterministic 64-bit rolling checksum over chunked bytes (overflow-safe in U64).
fnv_update : U64, List(U8) -> U64
fnv_update = |seed, bytes| {
	var $h = seed
	for b in bytes {
		$h = (($h * 131) + b.to_u64() + 1) % 4294967291
	}
	$h
}

fnv_init : U64
fnv_init = 2166136261

upload_err_str : Upload.Error -> Str
upload_err_str = |err| match err {
	NotStaged => "not_staged"
	UploadFailed(m) => m
}

read_err_json : Upload.ReadErr -> Str
read_err_json = |err| match err {
	TooLarge({ limit_bytes, received_at_least }) => Json.to_str({
		err: "too_large",
		limit_bytes,
		received_at_least,
	})
	Expired => Json.to_str({ err: "expired" })
	AlreadyConsumed => Json.to_str({ err: "already_consumed" })
	ReadFailed(m) => Json.to_str({ err: "read_failed", detail: m })
}

buf_err_json : Upload.BufferedErr -> Str
buf_err_json = |err| match err {
	TooLarge({ limit_bytes, received_at_least }) => Json.to_str({
		err: "too_large",
		limit_bytes,
		received_at_least,
	})
}

error_tag : Effects.Error -> Str
error_tag = |err| match err {
	InvalidArgument(_) => "invalid_argument"
	UnsupportedOperation(_) => "unsupported_operation"
	Timeout(_) => "timeout"
	LimitExceeded(_) => "limit_exceeded"
	PathEscape(_) => "path_escape"
	NotFound(_) => "not_found"
	AlreadyExists(_) => "already_exists"
	PermissionDenied(_) => "permission_denied"
	NetworkError(_) => "network_error"
	TlsError(_) => "tls_error"
	IoError(_) => "io_error"
	ProcessError(_) => "process_error"
	CommandSaturated(_) => "command_saturated"
	MultipartError(_) => "multipart_error"
	ProtocolError(_) => "protocol_error"
	Utf8Error(_) => "utf8_error"
	HostDecodeError(_) => "host_decode_error"
	Other(_) => "other"
}

handle_stdio! : () => Try(Web.Response, [RequestFailed(Str)])
handle_stdio! = || {
	o1 = Effects.stdout_write!("STDOUT_RAW:") ? |e| RequestFailed(Effects.error_to_str(e))
	o2 = Effects.stdout_line!("LINE1") ? |e| RequestFailed(Effects.error_to_str(e))
	o3 = Effects.stdout_write_bytes!([0x00, 0x01, 0xFE, 0xFF]) ? |e| RequestFailed(Effects.error_to_str(e))
	e1 = Effects.stderr_write!("STDERR_RAW:") ? |e| RequestFailed(Effects.error_to_str(e))
	e2 = Effects.stderr_line!("ERR1") ? |e| RequestFailed(Effects.error_to_str(e))
	e3 = Effects.stderr_write_bytes!([0xFF, 0x00, 0xAB]) ? |e| RequestFailed(Effects.error_to_str(e))
	Ok(
		Web.json(
			200,
			Json.to_str({
				stdout_bytes: o1 + o2 + o3,
				stderr_bytes: e1 + e2 + e3,
			}),
		),
	)
}

check_name_err : Str, U64 -> Str
check_name_err = |candidate, cap| match Effects.validate_bounded_name(candidate, cap) {
	Ok(_) => "ok"
	Err(e) => error_tag(e)
}

check_rel_err : Str, U64 -> Str
check_rel_err = |candidate, cap| match Effects.validate_bounded_relative_path(candidate, cap) {
	Ok(_) => "ok"
	Err(e) => error_tag(e)
}

handle_fs_os! : Context => Try(Web.Response, [RequestFailed(Str)])
handle_fs_os! = |ctx| {
	root = Effects.os_path_utf8(ctx.files_root)

	# 1. Bounded name & relative path validation checks.
	good_name_ok = check_name_err("report_2026-v1.bin", 64) == "ok"
	bad_dot_rej = check_name_err(".env", 64) == "invalid_argument"
	bad_win_rej = check_name_err("CON.txt", 64) == "invalid_argument"
	bad_len_rej = check_name_err("abcdefgh", 4) == "limit_exceeded"
	good_rel = Effects.validate_bounded_relative_path("os_demo/sample.bin", 4096) ? |e| RequestFailed(Effects.error_to_str(e))
	bad_esc_rej = check_rel_err("a/../secret", 4096) == "path_escape"

	# 2. Binary-safe OsPath write / metadata / list / read / delete.
	rel_os = Effects.os_path_utf8(good_rel)
	payload : List(U8)
	payload = [0x00, 0x41, 0x42, 0xFE, 0xFF, 0x10]
	wr = Effects.fs_write_os_bytes!({
		root,
		path: rel_os,
		content: payload,
		max_bytes: 1024,
		create_dirs: Bool.True,
		overwrite: Bool.True,
		sync: Bool.True,
	}) ? |e| RequestFailed(Effects.error_to_str(e))

	meta = Effects.fs_metadata!({ root, path: rel_os }) ? |e| RequestFailed(Effects.error_to_str(e))
	entries = Effects.fs_list_os!({ root, path: Effects.os_path_utf8("os_demo"), max_entries: 64 }) ? |e| RequestFailed(Effects.error_to_str(e))
	rd = Effects.fs_read_os_bytes!({ root, path: rel_os, max_bytes: 1024 }) ? |e| RequestFailed(Effects.error_to_str(e))

	var $found_entry = Bool.False
	for entry in entries {
		if entry.name == "sample.bin" and entry.os_name == Effects.os_path_utf8("sample.bin") and entry.size == 6 and entry.readable {
			$found_entry = Bool.True
		}
	}

	cwd_os = Effects.os_path_cwd!() ? |e| RequestFailed(Effects.error_to_str(e))
	tmp_os = Effects.os_path_temp_dir!() ? |e| RequestFailed(Effects.error_to_str(e))

	# 3. Unpaired Windows UTF-16 surrogate rejected cleanly on Unix.
	unpaired_win = Effects.os_path_windows_u16s([65, 0xD800, 66])
	unpaired_rej = match Effects.fs_metadata!({ root, path: unpaired_win }) {
		Err(InvalidArgument(_)) => Bool.True
		_ => Bool.False
	}

	# 4. Non-UTF-8 raw Unix byte filename: full roundtrip on Linux ext4/tmpfs, or VFS IoError (EILSEQ) on macOS APFS.
	raw_unix = Effects.os_path_unix_bytes([111, 115, 95, 100, 101, 109, 111, 47, 114, 97, 119, 95, 0xFF, 0xFE, 46, 98, 105, 110])
	raw_unix_mode = match Effects.fs_write_os_bytes!({
		root,
		path: raw_unix,
		content: [1, 2, 3, 4],
		max_bytes: 1024,
		create_dirs: Bool.False,
		overwrite: Bool.True,
		sync: Bool.False,
	}) {
		Ok(rw) => {
			rd2 = Effects.fs_read_os_bytes!({ root, path: raw_unix, max_bytes: 1024 }) ? |e| RequestFailed(Effects.error_to_str(e))
			_ = Effects.fs_delete_os!({ root, path: raw_unix, remove_empty_dir: Bool.False }) ? |e| RequestFailed(Effects.error_to_str(e))
			if rw.os_path == raw_unix and rd2.content == [1, 2, 3, 4] {
				"roundtrip_ok"
			} else {
				"roundtrip_mismatch"
			}
		}
		Err(IoError(_)) => "vfs_rejected_eilseq"
		Err(other) => "unexpected:${error_tag(other)}"
	}

	_ = Effects.fs_delete_os!({ root, path: rel_os, remove_empty_dir: Bool.False }) ? |e| RequestFailed(Effects.error_to_str(e))

	Ok(
		Web.json(
			200,
			Json.to_str({
				good_name_ok,
				bad_dot_rej,
				bad_win_rej,
				bad_len_rej,
				bad_esc_rej,
				written_bytes: wr.bytes,
				meta_exists: meta.exists,
				meta_is_file: meta.kind == File,
				meta_size: meta.size,
				meta_readable: meta.readable,
				meta_writable: meta.writable,
				meta_mtime_pos: meta.mtime_ms > 0,
				meta_atime_pos: meta.atime_ms > 0,
				found_entry: $found_entry,
				read_matches: rd.content == payload,
				cwd_nonempty: !Effects.os_path_display(cwd_os).is_empty(),
				tmp_nonempty: !Effects.os_path_display(tmp_os).is_empty(),
				unpaired_rej,
				raw_unix_mode,
			}),
		),
	)
}

DownloadPayload : {
	url : Str,
	dest : Str,
	max_bytes : U64,
	only_on_2xx : Bool,
	overwrite : Bool,
	follow : Bool,
	raw_dest : Bool,
	sha256 : Str,
}

handle_download! : Web.Request, Context => Try(Web.Response, [RequestFailed(Str)])
handle_download! = |req, ctx| {
	parsed : Try(DownloadPayload, _)
	parsed = Json.parse(Str.from_utf8_lossy(req.body))
	p = parsed ? |_| RequestFailed("invalid download JSON body")

	expected_sha = if !p.sha256.is_empty() {
		Some(p.sha256)
	} else {
		None
	}

	if !p.raw_dest {
		match Effects.validate_bounded_relative_path(p.dest, 4096) {
			Ok(_) => {}
			Err(e) => {
				return Ok(Web.json(400, Json.to_str({ err: error_tag(e), detail: Effects.error_to_str(e) })))
			}
		}
	}

	base = Effects.http_default_download_request({
		url: p.url,
		root: Effects.os_path_utf8(ctx.files_root),
		path: Effects.os_path_utf8(p.dest),
	})
	dl_req = {
		..base,
		max_bytes: p.max_bytes,
		only_on_2xx: p.only_on_2xx,
		overwrite: p.overwrite,
		create_dirs: Bool.True,
		follow_redirects: p.follow,
		max_redirects: if p.follow {
			5
		} else {
			0
		},
		expected_sha256: expected_sha,
	}

	match Effects.http_download!(dl_req) {
		Ok(dl) => Ok(
			Web.json(
				200,
				Json.to_str({
					status: dl.status,
					bytes: dl.bytes,
					sha256: dl.sha256,
					path: dl.path,
					redirects: dl.redirects,
				}),
			),
		)
		Err(e) => Ok(
			Web.json(
				422,
				Json.to_str({ err: error_tag(e), detail: Effects.error_to_str(e) }),
			),
		)
	}
}

handle_stage_read! : Web.Request, Str, Context => Try(Web.Response, [RequestFailed(Str)])
handle_stage_read! = |req, query, ctx| {
	mode = query_param(query, "mode") ?? "fold"
	part = query_u64(query, "part", 0)
	chunk_sz = query_u64(query, "chunk", 16384)
	limit_q = query_u64(query, "limit", 0)

	info = Upload.inspect!(req) ? |e| RequestFailed(upload_err_str(e))

	if mode == "return_token" {
		tok = Web.header(req, "x-roc-web-upload-handle") ?? ""
		reader = Upload.open_reader!(req, part) ? |e| RequestFailed(upload_err_str(e))
		# Read 1 small chunk so native read_fd is actively open when handler returns!
		first = Upload.PartReader.read!(Upload.PartReader.with_chunk_bytes(reader, 16))
		first_len = match first {
			Ok(Chunk(bs)) => List.len(bs)
			_ => 0
		}
		return Ok(Web.json(200, Json.to_str({ token: tok, first_len, part_count: List.len(info.parts) })))
	}

	reader0 = Upload.open_reader!(req, part) ? |e| RequestFailed(upload_err_str(e))

	# Verify one-shot mutual exclusion: second open_reader and publish must both fail.
	second_open_rejected = match Upload.open_reader!(req, part) {
		Err(UploadFailed(m)) => m.starts_with("already_consumed:")
		_ => Bool.False
	}
	publish_rejected = match Upload.publish!(req, part, ctx.files_root, "should_not_exist.bin") {
		Err(UploadFailed(m)) => m.starts_with("already_consumed:")
		_ => Bool.False
	}

	reader1 = Upload.PartReader.with_chunk_bytes(reader0, chunk_sz)
	reader = if limit_q > 0 {
		Upload.PartReader.with_limit(reader1, limit_q)
	} else {
		reader1
	}

	if mode == "narrow_fail" {
		return match Upload.PartReader.read_all!(reader) {
			Ok(bs) => Ok(Web.json(200, Json.to_str({ unexpected_ok_bytes: List.len(bs) })))
			Err(e) => Ok(Web.json(413, read_err_json(e)))
		}
	}

	if mode == "mixed" {
		# Partial read with narrowed chunk_sz, then mixed remainder read_all!
		first_res = Upload.PartReader.read!(reader)
		match first_res {
			Ok(Chunk(first_bytes)) => {
				rem_res = Upload.PartReader.read_all!(reader)
				match rem_res {
					Ok(rem_bytes) => {
						# Verify repeatable End twice after EOF.
						e1 = Upload.PartReader.read!(reader) == Ok(End)
						e2 = Upload.PartReader.read!(reader) == Ok(End)
						cs1 = fnv_update(fnv_init, first_bytes)
						cs2 = fnv_update(cs1, rem_bytes)
						Ok(
							Web.json(
								200,
								Json.to_str({
									mode: info.mode,
									first_len: List.len(first_bytes),
									rem_len: List.len(rem_bytes),
									total: List.len(first_bytes) + List.len(rem_bytes),
									checksum: cs2,
									end_repeat_ok: e1 and e2,
									second_open_rejected,
									publish_rejected,
								}),
							),
						)
					}
					Err(e) => Ok(Web.json(413, read_err_json(e)))
				}
			}
			Ok(End) => Ok(Web.json(200, Json.to_str({ total: 0, end_repeat_ok: Bool.True })))
			Err(e) => Ok(Web.json(413, read_err_json(e)))
		}
	} else {
		# mode == "fold"
		fold_res : Try({ bytes : U64, chunks : U64, checksum : U64 }, _)
		fold_res = Upload.PartReader.fold_chunks!(
			reader,
			{ bytes: 0.U64, chunks: 0.U64, checksum: fnv_init },
			|st, chunk| Ok({
				bytes: st.bytes + List.len(chunk),
				chunks: st.chunks + 1,
				checksum: fnv_update(st.checksum, chunk),
			}),
		)
		match fold_res {
			Ok(st) => {
				e1 = Upload.PartReader.read!(reader) == Ok(End)
				e2 = Upload.PartReader.read!(reader) == Ok(End)
				Ok(
					Web.json(
						200,
						Json.to_str({
							mode: info.mode,
							part_count: List.len(info.parts),
							total: st.bytes,
							chunks: st.chunks,
							checksum: st.checksum,
							end_repeat_ok: e1 and e2,
							second_open_rejected,
							publish_rejected,
						}),
					),
				)
			}
			Err(ChunkReadErr({ err, .. })) => Ok(Web.json(413, read_err_json(err)))
			Err(ChunkStepErr(_)) => Ok(Web.json(500, Json.to_str({ err: "step_err" })))
		}
	}
}

handle_buffered! : Web.Request, Str => Try(Web.Response, [RequestFailed(Str)])
handle_buffered! = |req, query| {
	mode = query_param(query, "mode") ?? "mixed"
	chunk_sz = query_u64(query, "chunk", 16)
	limit_q = query_u64(query, "limit", 0)

	b0 = Upload.buffered_from_request(req)
	b1 = Upload.buffered_with_chunk_bytes(b0, chunk_sz)
	b = if limit_q > 0 {
		Upload.buffered_with_limit(b1, limit_q)
	} else {
		b1
	}

	if mode == "narrow_fail" {
		return match Upload.buffered_read_all(b) {
			Ok(r) => Ok(Web.json(200, Json.to_str({ unexpected_ok_bytes: List.len(r.bytes) })))
			Err(e) => Ok(Web.json(413, buf_err_json(e)))
		}
	}

	is_buf_end : Upload.BufferedBody -> Bool
	is_buf_end = |done_b| match Upload.buffered_read(done_b) {
		Ok(End(done_b2)) => match Upload.buffered_read(done_b2) {
			Ok(End(_)) => Bool.True
			_ => Bool.False
		}
		_ => Bool.False
	}

	if mode == "fold" {
		res : Try({ state : { bytes : U64, chunks : U64, checksum : U64 }, body : Upload.BufferedBody }, _)
		res = Upload.buffered_fold_chunks!(
			b,
			{ bytes: 0.U64, chunks: 0.U64, checksum: fnv_init },
			|st, chunk| Ok({
				bytes: st.bytes + List.len(chunk),
				chunks: st.chunks + 1,
				checksum: fnv_update(st.checksum, chunk),
			}),
		)
		match res {
			Ok({ state, body: done_b }) => Ok(
				Web.json(
					200,
					Json.to_str({
						total: state.bytes,
						chunks: state.chunks,
						checksum: state.checksum,
						end_repeat_ok: is_buf_end(done_b),
					}),
				),
			)
			Err(ChunkReadErr({ err, .. })) => Ok(Web.json(413, buf_err_json(err)))
			Err(ChunkStepErr(_)) => Ok(Web.json(500, Json.to_str({ err: "step_err" })))
		}
	} else {
		match Upload.buffered_read(b) {
			Ok(Chunk(first_bytes, b_next)) => match Upload.buffered_read_all(b_next) {
				Ok({ bytes: rem_bytes, body: done_b }) => {
					cs1 = fnv_update(fnv_init, first_bytes)
					cs2 = fnv_update(cs1, rem_bytes)
					Ok(
						Web.json(
							200,
							Json.to_str({
								first_len: List.len(first_bytes),
								rem_len: List.len(rem_bytes),
								total: List.len(first_bytes) + List.len(rem_bytes),
								checksum: cs2,
								end_repeat_ok: is_buf_end(done_b),
							}),
						),
					)
				}
				Err(e) => Ok(Web.json(413, buf_err_json(e)))
			}
			Ok(End(_)) => Ok(Web.json(200, Json.to_str({ total: 0, end_repeat_ok: Bool.True })))
			Err(e) => Ok(Web.json(413, buf_err_json(e)))
		}
	}
}

handle_expired_read! : Str => Try(Web.Response, [RequestFailed(Str)])
handle_expired_read! = |query| {
	tok = query_param(query, "token") ? |_| RequestFailed("missing token")
	raw_chunk = Host.perform!(
		"upload.read_chunk",
		Json.to_str({ handle: tok, part: 0.U64, max_chunk_bytes: 64.U64 }),
	)
	raw_open = Host.perform!(
		"upload.open_reader",
		Json.to_str({ handle: tok, part: 0.U64 }),
	)
	Ok(
		Web.json(
			200,
			Json.to_str({
				read_expired: raw_chunk.contains("not_found:"),
				open_expired: raw_open.contains("not_found:"),
			}),
		),
	)
}

file_journey! : Context => Try(Web.Response, Effects.Error)
file_journey! = |ctx| {
	root = Effects.os_path_utf8(ctx.files_root)
	path = Effects.os_path_utf8
	info = Effects.host_info!()?
	Effects.fs_mkdir!({ root, path: path("folder") })?
	Effects.fs_hard_link!({ root, path: path("lines.txt"), to: path("folder/copy") })?
	reader = Effects.file_open_reader!({ root, path: path("folder/copy") })?
	Effects.fs_rename!({ root, path: path("lines.txt"), to: path("folder/moved") })?
	one = Effects.file_read_line!(reader, 64)?
	two = Effects.file_read!(reader, 64)?
	Effects.file_close!(reader)?
	Effects.fs_delete_all!({ root, path: path("folder"), max_entries: 32 })?
	Ok(Web.json(200, Json.to_str({ first: Str.from_utf8_lossy(one.bytes), last: Str.from_utf8_lossy(two.bytes), os: info.os, executable: info.executable })))
}

respond! : Web.Request, Context => Try(Web.Response, [RequestFailed(Str)])
respond! = |req, ctx| {
	{ path, query } = split_target(req.target)

	if req.method == "POST" and path == "/file-journey" {
		return file_journey!(ctx).map_err(|e| RequestFailed(Effects.error_to_str(e)))
	}
	if req.method == "POST" and path == "/child" {
		child = Effects.env_get!("TEST_CHILD_EXECUTABLE") ? |e| RequestFailed(Effects.error_to_str(e))
		match child {
			Some(program_path) => {
				match Effects.cmd_run!({ ..Effects.cmd_default_request(program_path, ["-c", "import time; time.sleep(0.5)"]), inherit_env: Bool.True }) {
					Ok(child_result) => return Ok(Web.text(if child_result.exit_code == 0 200 else 500, "done"))
					Err(CommandSaturated(_)) => return Ok(Web.text(503, "busy"))
					Err(e) => return Err(RequestFailed(Effects.error_to_str(e)))
				}
			}
			None => return Err(RequestFailed("missing test child"))
		}
	}
	if req.method == "GET" and path == "/health" {
		return Ok(Web.text(200, "ok"))
	}
	if req.method == "GET" and path == "/stats" {
		stats = Upload.stats!() ? |e| RequestFailed(upload_err_str(e))
		return Ok(Web.json(200, Json.to_str(stats)))
	}
	if req.method == "POST" and path == "/stdio" {
		return handle_stdio!()
	}
	if req.method == "POST" and path == "/fs-os" {
		return handle_fs_os!(ctx)
	}
	if req.method == "POST" and path == "/download" {
		return handle_download!(req, ctx)
	}
	if req.method == "POST" and path == "/stage-read" {
		return handle_stage_read!(req, query, ctx)
	}
	if req.method == "POST" and path == "/buffered" {
		return handle_buffered!(req, query)
	}
	if req.method == "POST" and path == "/expired-read" {
		return handle_expired_read!(query)
	}

	Ok(Web.text(404, "not found"))
}
