import Web
import Host
import Body

## Request-scoped staged inbound upload inspection, publishing, and one-shot streaming reads.
##
## Note on transport timing: staged request bodies on `ROC_WEB_STAGE_PATH` are streamed
## to private temporary files on disk by the native H1/H2 transport *before* handler dispatch.
## `PartReader` provides bounded, request-scoped, one-shot sequential chunk reads over the
## already-staged part without loading entire payloads into RAM or JSON, and expires
## automatically when the request handler returns.
Upload := [].{
	default_chunk_bytes : U64
	default_chunk_bytes = 65536

	max_chunk_bytes : U64
	max_chunk_bytes = 1048576

	Part : {
		index : U64,
		kind : Str,
		name : Str,
		filename : Str,
		content_type : Str,
		bytes : U64,
		sha256 : Str,
		consumed : Bool,
	}

	Info : {
		mode : Str,
		total_bytes : U64,
		staged_disk_bytes : U64,
		parts : List(Part),
	}

	Published : {
		part : U64,
		bytes : U64,
		sha256 : Str,
		path : Str,
	}

	Stats : {
		active_writers : U64,
		active_handles : U64,
		active_sessions : U64,
		staged_files : U64,
		staged_disk_bytes : U64,
		total_completed : U64,
		total_aborted : U64,
		total_published : U64,
		total_discarded : U64,
	}

	Error : [NotStaged, UploadFailed(Str)]

	Read : [Chunk(List(U8)), End]

	ReadErr : [
		TooLarge({ limit_bytes : U64, received_at_least : U64 }),
		Expired,
		AlreadyConsumed,
		ReadFailed(Str),
	]

	## Request-scoped one-shot sequential chunk reader backed by a native staged part.
	## Opening a reader claims the part exclusively (cannot be published, discarded, or
	## opened a second time). The native handle expires immediately when the request ends.
	PartReader := [
		PartReader(
			{
				handle : Str,
				part : U64,
				total_bytes : U64,
				limit_bytes : U64,
				chunk_bytes : U64,
			},
		),
	].{
		## Render without exposing the request-scoped handle token.
		to_inspect : PartReader -> Str
		to_inspect = |_| "Upload.PartReader(<staged>)"

		part_index : PartReader -> U64
		part_index = |PartReader(r)| r.part

		total_bytes : PartReader -> U64
		total_bytes = |PartReader(r)| r.total_bytes

		limit : PartReader -> U64
		limit = |PartReader(r)| r.limit_bytes

		chunk_bytes : PartReader -> U64
		chunk_bytes = |PartReader(r)| r.chunk_bytes

		## Strictly narrow the total byte cap for this reader (never widens).
		with_limit : PartReader, U64 -> PartReader
		with_limit = |PartReader(r), requested| {
			next = if requested < r.limit_bytes {
				requested
			} else {
				r.limit_bytes
			}
			PartReader({ ..r, limit_bytes: next })
		}

		## Strictly narrow the per-read chunk cap (clamped to 1..1_048_576, never widens).
		with_chunk_bytes : PartReader, U64 -> PartReader
		with_chunk_bytes = |PartReader(r), requested| {
			clamped = if requested == 0 {
				1
			} else if requested > max_chunk_bytes {
				max_chunk_bytes
			} else {
				requested
			}
			next = if clamped < r.chunk_bytes {
				clamped
			} else {
				r.chunk_bytes
			}
			PartReader({ ..r, chunk_bytes: next })
		}

		## Read the next bounded chunk from the native staged part.
		## `End` is stable and may be observed repeatedly once EOF is reached.
		read! : PartReader => Try(Read, ReadErr)
		read! = |PartReader(r)| {
			raw = Host.perform!(
				"upload.read_chunk",
				Json.to_str(
					{
						handle: r.handle,
						part: r.part,
						max_chunk_bytes: r.chunk_bytes,
						max_total_bytes: r.limit_bytes,
					},
				),
			)
			reply : Try({ ok : { chunk_base64 : Str, bytes : U64, offset : U64, eof : Bool } }, _)
			reply = Json.parse(raw)
			match reply {
				Ok(res) =>
					if res.ok.eof {
						Ok(End)
					} else {
						bytes = decode_base64(res.ok.chunk_base64) ? |_| ReadFailed("Invalid base64 chunk from host")
						Ok(Chunk(bytes))
					}
				Err(_) => Err(decode_read_error(raw, r.limit_bytes))
			}
		}

		## Sequentially fold every remaining chunk through an effectful step function.
		## Stops on the first step error or read error; unread staged files are cleaned up
		## automatically when the request handler returns.
		fold_chunks! : PartReader, state, (state, List(U8) => Try(state, err)) => Try(state, [ChunkReadErr({ err : ReadErr, state : state }), ChunkStepErr(err)])
		fold_chunks! = |reader, state, step!|
			match PartReader.read!(reader) {
				Ok(Chunk(chunk)) =>
					match step!(state, chunk) {
						Ok(next_state) => PartReader.fold_chunks!(reader, next_state, step!)
						Err(step_err) => Err(ChunkStepErr(step_err))
					}
				Ok(End) => Ok(state)
				Err(read_err) => Err(ChunkReadErr({ err: read_err, state }))
			}

		## Read all remaining bytes from the current native cursor while enforcing `limit`.
		## Supports mixed remainder reads after partial `read!` calls and returns `[]` on
		## repeated calls after EOF.
		read_all! : PartReader => Try(List(U8), ReadErr)
		read_all! = |reader| read_all_loop!(reader, [])
	}

	inspect! : Web.Request => Try(Info, Error)
	inspect! = |req| {
		handle = Web.header(req, "x-roc-web-upload-handle") ? |_| NotStaged
		raw = Host.perform!("upload.inspect", Json.to_str({ handle: handle }))
		reply : Try({ ok : Info }, _)
		reply = Json.parse(raw)
		match reply {
			Ok(r) => Ok(r.ok)
			Err(_) => Err(decode_error(raw, "Cannot inspect staged upload"))
		}
	}

	## Claim a staged part for one-shot sequential chunk reads within this request.
	open_reader! : Web.Request, U64 => Try(PartReader, Error)
	open_reader! = |req, part| {
		handle = Web.header(req, "x-roc-web-upload-handle") ? |_| NotStaged
		raw = Host.perform!("upload.open_reader", Json.to_str({ handle, part }))
		reply : Try({ ok : { part : U64, bytes : U64 } }, _)
		reply = Json.parse(raw)
		match reply {
			Ok(r) => Ok(
				PartReader({
					handle,
					part: r.ok.part,
					total_bytes: r.ok.bytes,
					limit_bytes: r.ok.bytes,
					chunk_bytes: default_chunk_bytes,
				}),
			)
			Err(_) => Err(decode_error(raw, "Cannot open staged part reader"))
		}
	}

	## Choose the destination after checking the actor. Publishing consumes the part.
	publish! : Web.Request, U64, Str, Str => Try(Published, Error)
	publish! = |req, part, root, path| {
		handle = Web.header(req, "x-roc-web-upload-handle") ? |_| NotStaged
		raw = Host.perform!(
			"upload.publish",
			Json.to_str({ handle, part, root, path, create_dirs: Bool.True, overwrite: Bool.False }),
		)
		reply : Try({ ok : Published }, _)
		reply = Json.parse(raw)
		match reply {
			Ok(r) => Ok(r.ok)
			Err(_) => Err(decode_error(raw, "Cannot publish staged part"))
		}
	}

	## Explicitly reject and unlink an unwanted staged part before the request ends.
	discard! : Web.Request, U64 => Try({}, Error)
	discard! = |req, part| {
		handle = Web.header(req, "x-roc-web-upload-handle") ? |_| NotStaged
		raw = Host.perform!("upload.discard", Json.to_str({ handle, part }))
		reply : Try({ ok : { discarded : Bool, part : U64 } }, _)
		reply = Json.parse(raw)
		match reply {
			Ok(_) => Ok({})
			Err(_) => Err(decode_error(raw, "Cannot discard staged part"))
		}
	}

	## Read live aggregate staging counters for observability and verification.
	stats! : () => Try(Stats, Error)
	stats! = || {
		raw = Host.perform!("upload.stats", "{}")
		reply : Try({ ok : Stats }, _)
		reply = Json.parse(raw)
		match reply {
			Ok(r) => Ok(r.ok)
			Err(_) => Err(decode_error(raw, "Cannot read upload staging stats"))
		}
	}

	## Explicit-cursor buffered-body helper delegating to `Body` for ordinary non-staged
	## `Web.Request` bodies (also available directly via `Body` once exposed in `main.roc`).
	BufferedBody : Body.Body
	BufferedRead : Body.Read
	BufferedErr : Body.Err

	buffered_from_request : Web.Request -> BufferedBody
	buffered_from_request = |req| Body.from_request(req)

	buffered_from_bytes : List(U8) -> BufferedBody
	buffered_from_bytes = |bytes| Body.from_bytes(bytes)

	buffered_with_limit : BufferedBody, U64 -> BufferedBody
	buffered_with_limit = |b, lim| Body.with_limit(b, lim)

	buffered_with_chunk_bytes : BufferedBody, U64 -> BufferedBody
	buffered_with_chunk_bytes = |b, sz| Body.with_chunk_bytes(b, sz)

	buffered_read : BufferedBody -> Try(BufferedRead, BufferedErr)
	buffered_read = |b| Body.read(b)

	buffered_read_all : BufferedBody -> Try({ bytes : List(U8), body : BufferedBody }, BufferedErr)
	buffered_read_all = |b| Body.read_all(b)

	buffered_fold_chunks! : BufferedBody, state, (state, List(U8) => Try(state, err)) => Try({ state : state, body : BufferedBody }, [ChunkReadErr({ err : BufferedErr, state : state }), ChunkStepErr(err)])
	buffered_fold_chunks! = |b, state, step!| Body.fold_chunks!(b, state, step!)
}

read_all_loop! : Upload.PartReader, List(U8) => Try(List(U8), Upload.ReadErr)
read_all_loop! = |reader, acc|
	match Upload.PartReader.read!(reader) {
		Ok(Chunk(chunk)) => read_all_loop!(reader, acc.concat(chunk))
		Ok(End) => Ok(acc)
		Err(err) => Err(err)
	}

decode_error : Str, Str -> Upload.Error
decode_error = |raw, fallback| {
	parsed : Try({ error : Str }, _)
	parsed = Json.parse(raw)
	match parsed {
		Ok(e) => UploadFailed(e.error)
		Err(_) => UploadFailed(fallback)
	}
}

decode_read_error : Str, U64 -> Upload.ReadErr
decode_read_error = |raw, fallback_limit| {
	parsed : Try({ error : Str }, _)
	parsed = Json.parse(raw)
	msg = match parsed {
		Ok(e) => e.error
		Err(_) => "Cannot read staged part chunk"
	}
	if msg.starts_with("not_found:") {
		Expired
	} else if msg.starts_with("already_consumed:") {
		AlreadyConsumed
	} else if msg.starts_with("payload_too_large:") {
		lim = parse_kv_u64(msg, "limit_bytes=") ?? fallback_limit
		at_least = parse_kv_u64(msg, "received_at_least=") ?? (lim + 1)
		TooLarge({ limit_bytes: lim, received_at_least: at_least })
	} else {
		ReadFailed(msg)
	}
}

parse_kv_u64 : Str, Str -> Try(U64, [NotFound])
parse_kv_u64 = |text, key| {
	{ after, .. } = text.split_first(key) ? |_| NotFound
	token = match after.split_first(" ") {
		Ok({ before, .. }) => before
		Err(NotFound) => after
	}
	val = U64.from_str(token) ? |_| NotFound
	Ok(val)
}

b64_val : U8 -> Try(U8, [BadBase64])
b64_val = |c|
	if c >= 65 and c <= 90 {
		Ok(c - 65)
	} else if c >= 97 and c <= 122 {
		Ok(c - 97 + 26)
	} else if c >= 48 and c <= 57 {
		Ok(c - 48 + 52)
	} else if c == 43 {
		Ok(62)
	} else if c == 47 {
		Ok(63)
	} else {
		Err(BadBase64)
	}

decode_base64 : Str -> Try(List(U8), [BadBase64])
decode_base64 = |input| {
	bytes = Str.to_utf8(input)
	n = bytes.len()
	if n == 0 {
		return Ok([])
	}
	if n % 4 != 0 {
		return Err(BadBase64)
	}
	var $out = List.with_capacity((n / 4) * 3)
	var $i = 0.U64
	while $i < n {
		c0 = bytes.get($i) ? |_| BadBase64
		c1 = bytes.get($i + 1) ? |_| BadBase64
		c2 = bytes.get($i + 2) ? |_| BadBase64
		c3 = bytes.get($i + 3) ? |_| BadBase64
		v0 = b64_val(c0)?
		v1 = b64_val(c1)?
		b0 = U8.bitwise_or(U8.shl_wrap(v0, 2), U8.shr_wrap(v1, 4))
		$out = $out.append(b0)
		if c2 != 61 {
			v2 = b64_val(c2)?
			b1 = U8.bitwise_or(U8.shl_wrap(U8.bitwise_and(v1, 0x0F), 4), U8.shr_wrap(v2, 2))
			$out = $out.append(b1)
			if c3 != 61 {
				v3 = b64_val(c3)?
				b2 = U8.bitwise_or(U8.shl_wrap(U8.bitwise_and(v2, 0x03), 6), v3)
				$out = $out.append(b2)
			}
		} else if c3 != 61 {
			return Err(BadBase64)
		}
		$i = $i + 4
	}
	Ok($out)
}

expect decode_base64("") == Ok([])
expect decode_base64("SGVsbG8=") == Ok(Str.to_utf8("Hello"))
expect decode_base64("AP8=") == Ok([0, 255])
expect decode_read_error("{\"error\":\"payload_too_large: limit_bytes=500 received_at_least=501\"}", 0) == TooLarge({ limit_bytes: 500, received_at_least: 501 })
expect decode_read_error("{\"error\":\"not_found: expired\"}", 0) == Expired
expect decode_read_error("{\"error\":\"already_consumed: used\"}", 0) == AlreadyConsumed
