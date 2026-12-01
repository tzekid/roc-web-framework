import Web

## Bounded, explicit-cursor chunk reader for ordinary buffered request bodies (`Web.Request.body`).
##
## Mirrors `Upload.PartReader`'s narrowing limits, repeatable `End`, `fold_chunks!`,
## and mixed remainder `read_all` semantics for non-staged buffered bodies without
## mutating host state.
Body := [
	Body(
		{
			bytes : List(U8),
			offset : U64,
			limit_bytes : U64,
			chunk_bytes : U64,
		},
	),
].{
	default_chunk_bytes : U64
	default_chunk_bytes = 65536

	Read : [Chunk(List(U8), Body), End(Body)]

	Err : [TooLarge({ limit_bytes : U64, received_at_least : U64 })]

	## Wrap an ordinary byte list as a bounded chunk cursor.
	from_bytes : List(U8) -> Body
	from_bytes = |bytes| Body({
		bytes,
		offset: 0,
		limit_bytes: bytes.len(),
		chunk_bytes: default_chunk_bytes,
	})

	## Wrap an ordinary buffered `Web.Request` body as a bounded chunk cursor.
	from_request : Web.Request -> Body
	from_request = |req| from_bytes(req.body)

	## Current total byte limit enforced by this cursor.
	limit : Body -> U64
	limit = |Body(b)| b.limit_bytes

	## Current per-read maximum chunk size in bytes.
	chunk_bytes : Body -> U64
	chunk_bytes = |Body(b)| b.chunk_bytes

	## Current byte offset already consumed from the body.
	offset : Body -> U64
	offset = |Body(b)| b.offset

	## Unread bytes remaining in the underlying buffer.
	remaining : Body -> U64
	remaining = |Body(b)|
		if b.offset >= b.bytes.len() {
			0
		} else {
			b.bytes.len() - b.offset
		}

	## Strictly narrow the total byte limit (never widens beyond the current limit).
	with_limit : Body, U64 -> Body
	with_limit = |Body(b), requested| {
		next_limit = if requested < b.limit_bytes {
			requested
		} else {
			b.limit_bytes
		}
		Body({ ..b, limit_bytes: next_limit })
	}

	## Strictly narrow the per-read chunk size (clamped to >= 1, never widens).
	with_chunk_bytes : Body, U64 -> Body
	with_chunk_bytes = |Body(b), requested| {
		clamped = if requested == 0 {
			1
		} else {
			requested
		}
		next_chunk = if clamped < b.chunk_bytes {
			clamped
		} else {
			b.chunk_bytes
		}
		Body({ ..b, chunk_bytes: next_chunk })
	}

	## Read the next bounded chunk, advancing the explicit cursor.
	## `End` is repeatable once the end of the body is reached within the limit.
	read : Body -> Try(Read, Err)
	read = |Body(b)| {
		total = b.bytes.len()
		if b.offset > b.limit_bytes {
			return Err(TooLarge({ limit_bytes: b.limit_bytes, received_at_least: b.offset }))
		}
		if b.offset >= total {
			return Ok(End(Body(b)))
		}
		if b.offset == b.limit_bytes {
			return Err(TooLarge({ limit_bytes: b.limit_bytes, received_at_least: b.offset + 1 }))
		}
		rem_total = total - b.offset
		rem_budget = b.limit_bytes - b.offset
		want = if rem_total < b.chunk_bytes {
			rem_total
		} else {
			b.chunk_bytes
		}
		if want > rem_budget {
			return Err(TooLarge({ limit_bytes: b.limit_bytes, received_at_least: b.limit_bytes + 1 }))
		}
		slice = b.bytes.sublist({ start: b.offset, len: want })
		next = Body({ ..b, offset: b.offset + want })
		Ok(Chunk(slice, next))
	}

	## Read all remaining bytes from the current cursor position while enforcing `limit`.
	## Works cleanly after partial `read` calls and returns an empty list on repeated EOF.
	read_all : Body -> Try({ bytes : List(U8), body : Body }, Err)
	read_all = |Body(b)| {
		total = b.bytes.len()
		if b.offset > b.limit_bytes {
			return Err(TooLarge({ limit_bytes: b.limit_bytes, received_at_least: b.offset }))
		}
		if total > b.limit_bytes {
			return Err(TooLarge({ limit_bytes: b.limit_bytes, received_at_least: b.limit_bytes + 1 }))
		}
		if b.offset >= total {
			return Ok({ bytes: [], body: Body(b) })
		}
		rem = b.bytes.sublist({ start: b.offset, len: total - b.offset })
		Ok({ bytes: rem, body: Body({ ..b, offset: total }) })
	}

	## Fold remaining chunks sequentially with a pure step function.
	fold_chunks : Body, state, (state, List(U8) -> Try(state, err)) -> Try({ state : state, body : Body }, [ChunkReadErr({ err : Err, state : state }), ChunkStepErr(err)])
	fold_chunks = |body, state, step|
		match read(body) {
			Ok(Chunk(chunk, next_body)) =>
				match step(state, chunk) {
					Ok(next_state) => fold_chunks(next_body, next_state, step)
					Err(step_err) => Err(ChunkStepErr(step_err))
				}
			Ok(End(done_body)) => Ok({ state, body: done_body })
			Err(read_err) => Err(ChunkReadErr({ err: read_err, state }))
		}

	## Fold remaining chunks sequentially with an effectful step function.
	fold_chunks! : Body, state, (state, List(U8) => Try(state, err)) => Try({ state : state, body : Body }, [ChunkReadErr({ err : Err, state : state }), ChunkStepErr(err)])
	fold_chunks! = |body, state, step!|
		match read(body) {
			Ok(Chunk(chunk, next_body)) =>
				match step!(state, chunk) {
					Ok(next_state) => fold_chunks!(next_body, next_state, step!)
					Err(step_err) => Err(ChunkStepErr(step_err))
				}
			Ok(End(done_body)) => Ok({ state, body: done_body })
			Err(read_err) => Err(ChunkReadErr({ err: read_err, state }))
		}
}

expect {
	# Partial reads + mixed remainder read_all + repeatable End.
	b0 = Body.from_bytes(Str.to_utf8("abcdefghij")).with_chunk_bytes(3)
	match Body.read(b0) {
		Ok(Chunk(c1, b1)) =>
			match Body.read_all(b1) {
				Ok({ bytes: rem, body: b2 }) =>
					match Body.read(b2) {
						Ok(End(b3)) =>
							match Body.read(b3) {
								Ok(End(_)) => c1 == Str.to_utf8("abc") and rem == Str.to_utf8("defghij")
								_ => Bool.False
							}
						_ => Bool.False
					}
				Err(_) => Bool.False
			}
		_ => Bool.False
	}
}

expect {
	# Narrowing only: with_limit & with_chunk_bytes never widen.
	b = Body.from_bytes(Str.to_utf8("0123456789"))
		.with_limit(5)
		.with_limit(999)
		.with_chunk_bytes(2)
		.with_chunk_bytes(100)
	Body.limit(b) == 5 and Body.chunk_bytes(b) == 2
}

expect {
	# Exceeding narrowed limit fails explicitly with TooLarge.
	b = Body.from_bytes(Str.to_utf8("0123456789")).with_limit(4).with_chunk_bytes(2)
	match Body.read(b) {
		Ok(Chunk(c1, b1)) =>
			match Body.read(b1) {
				Ok(Chunk(c2, b2)) =>
					match Body.read(b2) {
						Err(TooLarge({ limit_bytes: 4, received_at_least: 5 })) =>
							c1 == Str.to_utf8("01") and c2 == Str.to_utf8("23")
						_ => Bool.False
					}
				_ => Bool.False
			}
		_ => Bool.False
	}
}

expect {
	# Pure fold_chunks accumulates all chunks cleanly.
	b = Body.from_bytes(Str.to_utf8("hello world")).with_chunk_bytes(4)
	match Body.fold_chunks(b, 0.U64, |acc, chunk| Ok(acc + chunk.len())) {
		Ok({ state: total, body: done }) => total == 11 and Body.remaining(done) == 0
		Err(_) => Bool.False
	}
}
