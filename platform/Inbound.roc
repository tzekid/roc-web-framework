import Web
import Host

## Incremental, backpressured inbound request body reader for an opt-in exact
## `ROC_WEB_STREAM_PATH` route.
##
## Unlike `Body` (ordinary buffered `Web.Request.body`) and `Upload` (disk-staged
## bodies completed before handler dispatch), a route configured via
## `ROC_WEB_STREAM_PATH` dispatches the request handler immediately upon header
## completion with an empty `req.body` and a private, request-scoped handle token
## in `x-roc-web-inbound-handle` (stripped on all untrusted incoming requests).
##
## Calling `Inbound.Reader.read!` returns each arriving chunk from a bounded
## native ring (4 x 64 KiB) as soon as bytes arrive—allowing handlers to act on
## chunk 1 before the client transmits chunk 2—while applying HTTP/1.1 TCP read
## suspension and HTTP/2 flow-control backpressure, read deadlines, immediate
## cancellation wakeups on disconnect/reset, and clean early-return responses.
Inbound := [].{
	default_chunk_bytes : U64
	default_chunk_bytes = 65536

	max_chunk_bytes : U64
	max_chunk_bytes = 65536

	default_max_body_bytes : U64
	default_max_body_bytes = 67108864

	default_timeout_ms : U64
	default_timeout_ms = 30000

	Read : [Chunk(List(U8)), End]

	ReadErr : [
		TooLarge({ limit_bytes : U64, received_at_least : U64 }),
		Canceled(Str),
		TimedOut,
		Expired,
		Closed,
		ReadFailed(Str),
	]

	Error : [NotStreaming, StreamFailed(Str)]

	Stats : {
		active_streams : U64,
		active_rings : U64,
		buffered_bytes : U64,
		total_admitted : U64,
		total_completed : U64,
		total_canceled : U64,
		total_timed_out : U64,
		total_early_closed : U64,
		total_rejected : U64,
		total_bytes_in : U64,
		total_bytes_read : U64,
	}

	## Request-scoped incremental reader bound to a live native inbound ring.
	## The underlying handle token is revoked automatically when the handler returns.
	Reader := [
		Reader(
			{
				handle : Str,
				limit_bytes : U64,
				chunk_bytes : U64,
				timeout_ms : U64,
			},
		),
	].{
		## Render without exposing the request-scoped handle token.
		to_inspect : Reader -> Str
		to_inspect = |_| "Inbound.Reader(<streaming>)"

		limit : Reader -> U64
		limit = |Reader(r)| r.limit_bytes

		chunk_bytes : Reader -> U64
		chunk_bytes = |Reader(r)| r.chunk_bytes

		timeout_ms : Reader -> U64
		timeout_ms = |Reader(r)| r.timeout_ms

		## Strictly narrow the total byte limit enforced by this reader (never widens).
		with_limit : Reader, U64 -> Reader
		with_limit = |Reader(r), requested| {
			next = if requested < r.limit_bytes {
				requested
			} else {
				r.limit_bytes
			}
			Reader({ ..r, limit_bytes: next })
		}

		## Strictly narrow the per-read chunk cap (clamped to 1..65536, never widens).
		with_chunk_bytes : Reader, U64 -> Reader
		with_chunk_bytes = |Reader(r), requested| {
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
			Reader({ ..r, chunk_bytes: next })
		}

		## Strictly narrow the per-read deadline in milliseconds (clamped >= 1, never widens).
		with_timeout_ms : Reader, U64 -> Reader
		with_timeout_ms = |Reader(r), requested| {
			clamped = if requested == 0 {
				1
			} else {
				requested
			}
			next = if clamped < r.timeout_ms {
				clamped
			} else {
				r.timeout_ms
			}
			Reader({ ..r, timeout_ms: next })
		}

		## Read the next available bounded chunk from the live native ring.
		## Returns immediately once >= 1 byte arrives; returns `End` repeatedly at EOF;
		## wakes immediately with `Canceled` on client disconnect/reset or `TimedOut`
		## if the deadline expires.
		read! : Reader => Try(Read, ReadErr)
		read! = |Reader(r)| {
			raw = Host.perform!(
				"inbound.read_chunk",
				Json.to_str(
					{
						handle: r.handle,
						max_chunk_bytes: r.chunk_bytes,
						max_total_bytes: r.limit_bytes,
						timeout_ms: r.timeout_ms,
					},
				),
			)
			reply : Try({ ok : { bytes : U64, offset : U64, eof : Bool, chunk_base64 : Str } }, _)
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

		## Explicitly close the stream early and release its ring buffer before returning.
		close! : Reader => Try({}, Error)
		close! = |Reader(r)| {
			raw = Host.perform!("inbound.close", Json.to_str({ handle: r.handle }))
			reply : Try({ ok : { closed : Bool } }, _)
			reply = Json.parse(raw)
			match reply {
				Ok(_) => Ok({})
				Err(_) => Err(decode_error(raw, "Cannot close inbound stream"))
			}
		}

		## Sequentially fold arriving chunks through an effectful step function.
		fold_chunks! : Reader, state, (state, List(U8) => Try(state, err)) => Try(state, [ChunkReadErr({ err : ReadErr, state : state }), ChunkStepErr(err)])
		fold_chunks! = |reader, state, step!|
			match Reader.read!(reader) {
				Ok(Chunk(chunk)) =>
					match step!(state, chunk) {
						Ok(next_state) => Reader.fold_chunks!(reader, next_state, step!)
						Err(step_err) => Err(ChunkStepErr(step_err))
					}
				Ok(End) => Ok(state)
				Err(read_err) => Err(ChunkReadErr({ err: read_err, state }))
			}

		## Read all remaining chunks into a byte list while enforcing `limit` and `timeout_ms`.
		read_all! : Reader => Try(List(U8), ReadErr)
		read_all! = |reader| read_all_loop!(reader, [])
	}

	## Open the request-scoped incremental reader for a matched `ROC_WEB_STREAM_PATH` request.
	open : Web.Request -> Try(Reader, [NotStreaming])
	open = |req| {
		handle = Web.header(req, "x-roc-web-inbound-handle") ? |_| NotStreaming
		Ok(
			Reader({
				handle,
				limit_bytes: default_max_body_bytes,
				chunk_bytes: default_chunk_bytes,
				timeout_ms: default_timeout_ms,
			}),
		)
	}

	## Read live aggregate inbound-streaming counters for observability and resource checks.
	stats! : () => Try(Stats, Error)
	stats! = || {
		raw = Host.perform!("inbound.stats", "{}")
		reply : Try({ ok : Stats }, _)
		reply = Json.parse(raw)
		match reply {
			Ok(r) => Ok(r.ok)
			Err(_) => Err(decode_error(raw, "Cannot read inbound stream stats"))
		}
	}
}

read_all_loop! : Inbound.Reader, List(U8) => Try(List(U8), Inbound.ReadErr)
read_all_loop! = |reader, acc|
	match Inbound.Reader.read!(reader) {
		Ok(Chunk(chunk)) => read_all_loop!(reader, acc.concat(chunk))
		Ok(End) => Ok(acc)
		Err(err) => Err(err)
	}

decode_error : Str, Str -> Inbound.Error
decode_error = |raw, fallback| {
	parsed : Try({ error : Str }, _)
	parsed = Json.parse(raw)
	match parsed {
		Ok(e) => StreamFailed(e.error)
		Err(_) => StreamFailed(fallback)
	}
}

decode_read_error : Str, U64 -> Inbound.ReadErr
decode_read_error = |raw, fallback_limit| {
	parsed : Try({ error : Str }, _)
	parsed = Json.parse(raw)
	msg = match parsed {
		Ok(e) => e.error
		Err(_) => "Cannot read inbound stream chunk"
	}
	if msg.starts_with("not_found:") {
		Expired
	} else if msg.starts_with("closed:") {
		Closed
	} else if msg.starts_with("timeout:") {
		TimedOut
	} else if msg.starts_with("canceled:") {
		Canceled(msg.drop_prefix("canceled:").trim())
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
expect decode_read_error("{\"error\":\"canceled: client disconnected\"}", 0) == Canceled("client disconnected")
expect decode_read_error("{\"error\":\"timeout: read timed out\"}", 0) == TimedOut
expect decode_read_error("{\"error\":\"not_found: expired\"}", 0) == Expired
expect decode_read_error("{\"error\":\"closed: already closed\"}", 0) == Closed
expect {
	req = {
		method: "POST",
		target: "/stream-in",
		headers: [{ name: "x-roc-web-inbound-handle", value: "0123456789abcdef0123456789abcdef" }],
		body: [],
	}
	match Inbound.open(req) {
		Ok(r0) => {
			r1 = r0
				.with_limit(1024)
				.with_limit(999999)
				.with_chunk_bytes(4096)
				.with_chunk_bytes(65536)
				.with_timeout_ms(500)
				.with_timeout_ms(99999)
			Inbound.Reader.limit(r1) == 1024
				and Inbound.Reader.chunk_bytes(r1) == 4096
				and Inbound.Reader.timeout_ms(r1) == 500
				and Inbound.Reader.to_inspect(r1) == "Inbound.Reader(<streaming>)"
		}
		Err(_) => Bool.False
	}
}
