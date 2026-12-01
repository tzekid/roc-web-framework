import Host

## Bounded platform effects for the Roc web framework.
##
## All non-database host operations route through `Host.perform!` into
## `rf_effect(operation, json)`. Every effect enforces explicit deadlines,
## byte caps, and rooted filesystem boundaries, returning typed `Try(_, Error)`
## failures rather than silent truncation or ambient path traversal.
##
## Filesystem and command effects are intended strictly for trusted,
## application-chosen resources.
Effects := [].{

	## Typed failure returned by every effect operation.
	Error : [
		InvalidArgument(Str),
		UnsupportedOperation(Str),
		Timeout(Str),
		LimitExceeded(Str),
		PathEscape(Str),
		NotFound(Str),
		AlreadyExists(Str),
		PermissionDenied(Str),
		NetworkError(Str),
		TlsError(Str),
		IoError(Str),
		ProcessError(Str),
		CommandSaturated(Str),
		MultipartError(Str),
		ProtocolError(Str),
		Utf8Error(Str),
		HostDecodeError(Str),
		Other(Str),
	]

	Header : { name : Str, value : Str }
	EnvEntry : { name : Str, value : Str }

	## Decoded JSON DOM value used for the host effect envelope.
	JsonValue := [
		JNull,
		JBool(Bool),
		JInt(I64),
		JFloat(Str),
		JStr(Str),
		JArr(List(JsonValue)),
		JObj(List({ key : Str, value : JsonValue })),
	]

	## Outgoing HTTP(S) types.
	HttpBody : [NoBody, TextBody(Str), BytesBody(List(U8))]

	HttpRequest : {
		method : Str,
		url : Str,
		headers : List(Header),
		body : HttpBody,
		connect_timeout_ms : U64,
		timeout_ms : U64,
		max_response_bytes : U64,
		max_header_bytes : U64,
		follow_redirects : Bool,
		max_redirects : U64,
		ca_bundle : [Some(Str), None],
	}

	HttpResponse : {
		status : U16,
		effective_url : Str,
		headers : List(Header),
		body : Str,
		bytes : U64,
		redirects : U64,
		duration_ms : U64,
	}

	HttpBytesResponse : {
		status : U16,
		effective_url : Str,
		headers : List(Header),
		body : List(U8),
		bytes : U64,
		redirects : U64,
		duration_ms : U64,
	}

	## True binary-safe operating-system path representation.
	##
	## Valid Unicode paths use the single canonical `Utf8(Str)` tag across all
	## platforms. Non-UTF-8 Unix byte sequences (`UnixBytes`) and unpaired
	## Windows UTF-16 code units (`WindowsU16s`) roundtrip losslessly through
	## rooted filesystem and path effects without forcing lossy UTF-8 conversion.
	OsPath : [
		Utf8(Str),
		UnixBytes(List(U8)),
		WindowsU16s(List(U16)),
	]

	## Outgoing HTTP(S) streaming download into a rooted file.
	HttpDownloadRequest : {
		method : Str,
		url : Str,
		headers : List(Header),
		body : HttpBody,
		root : OsPath,
		path : OsPath,
		connect_timeout_ms : U64,
		timeout_ms : U64,
		max_bytes : U64,
		max_header_bytes : U64,
		follow_redirects : Bool,
		max_redirects : U64,
		ca_bundle : [Some(Str), None],
		overwrite : Bool,
		create_dirs : Bool,
		sync : Bool,
		only_on_2xx : Bool,
		expected_sha256 : [Some(Str), None],
	}

	HttpDownloadResponse : {
		status : U16,
		effective_url : Str,
		headers : List(Header),
		path : Str,
		os_path : OsPath,
		bytes : U64,
		sha256 : Str,
		redirects : U64,
		duration_ms : U64,
	}

	## Rooted filesystem types.
	FileKind : [File, Dir, Symlink, Other, Missing]

	FileReadText : { path : Str, content : Str, bytes : U64, mtime_ms : I64 }
	FileReadBytes : { path : Str, content : List(U8), bytes : U64, mtime_ms : I64 }
	FileWriteResult : { path : Str, bytes : U64 }
	FileStat : { exists : Bool, kind : FileKind, size : U64, mtime_ms : I64 }
	DirEntry : { name : Str, kind : FileKind, size : U64, mtime_ms : I64 }

	## Full rooted filesystem metadata including permissions and timestamps.
	FileMetadata : {
		exists : Bool,
		kind : FileKind,
		size : U64,
		mtime_ms : I64,
		atime_ms : I64,
		created_ms : [Some(I64), None],
		readable : Bool,
		writable : Bool,
		executable : Bool,
		os_path : OsPath,
	}

	## Lossless directory entry carrying both lossy display `name` and exact `os_name`.
	OsDirEntry : {
		name : Str,
		os_name : OsPath,
		kind : FileKind,
		size : U64,
		mtime_ms : I64,
		atime_ms : I64,
		created_ms : [Some(I64), None],
		readable : Bool,
		writable : Bool,
		executable : Bool,
	}

	OsFileReadBytes : {
		path : Str,
		os_path : OsPath,
		content : List(U8),
		bytes : U64,
		mtime_ms : I64,
	}

	OsFileWriteResult : {
		path : Str,
		os_path : OsPath,
		bytes : U64,
	}

	## Upload staging types.
	StagedUpload : {
		id : Str,
		staged_filename : Str,
		safe_name : Str,
		content_type : Str,
		bytes : U64,
		sha256 : Str,
	}

	CommittedUpload : { path : Str, bytes : U64, sha256 : Str }
	CleanupResult : { deleted : U64, scanned : U64 }

	## Authorized RFC 9110 byte-range / HEAD / ETag download types.
	RangeDownloadRequest : {
		root : Str,
		path : Str,
		range_header : [Some(Str), None],
		if_range : [Some(Str), None],
		if_none_match : [Some(Str), None],
		max_chunk_bytes : U64,
		content_type : Str,
		download_name : [Some(Str), None],
		inline : Bool,
		head_only : Bool,
		clamp_range : Bool,
	}

	RangeDownload : {
		status : U16,
		start : U64,
		end : U64,
		bytes : U64,
		content_length : U64,
		total_size : U64,
		content_range : [Some(Str), None],
		accept_ranges : Str,
		etag : Str,
		mtime_ms : I64,
		content_type : Str,
		content_disposition : [Some(Str), None],
		body : List(U8),
	}

	## Structural HTTP message shape compatible with `Web.Message`.
	ResponseMessage : { status : U16, headers : List(Header), body : List(U8) }

	## Multipart form-data types.
	MultipartPart : {
		name : Str,
		filename : [Some(Str), None],
		content_type : Str,
		headers : List(Header),
		bytes : U64,
		text : [Some(Str), None],
		data : List(U8),
	}

	MultipartForm : { boundary : Str, parts : List(MultipartPart) }

	## Argv-only command execution types.
	CmdStdin : [NoStdin, TextStdin(Str), BytesStdin(List(U8))]

	CmdRequest : {
		program : Str,
		args : List(Str),
		cwd : [Some(Str), None],
		cwd_root : [Some(Str), None],
		env : List(EnvEntry),
		inherit_env : Bool,
		search_path : Bool,
		stdin : CmdStdin,
		timeout_ms : U64,
		max_stdout_bytes : U64,
		max_stderr_bytes : U64,
		truncate_output : Bool,
	}

	CmdResult : {
		exit_code : I64,
		signal : [Some(I64), None],
		stdout : Str,
		stderr : Str,
		stdout_truncated : Bool,
		stderr_truncated : Bool,
		duration_ms : U64,
	}

	CmdBytesResult : {
		exit_code : I64,
		signal : [Some(I64), None],
		stdout : List(U8),
		stderr : List(U8),
		stdout_truncated : Bool,
		stderr_truncated : Bool,
		duration_ms : U64,
	}

	## Bounded TCP client types.
	TcpPayload : [EmptyTcp, TextTcp(Str), BytesTcp(List(U8))]

	TcpExchangeRequest : {
		host : Str,
		port : U16,
		data : TcpPayload,
		connect_timeout_ms : U64,
		timeout_ms : U64,
		max_read_bytes : U64,
		shutdown_write : Bool,
		read_until_eof : Bool,
		delimiter : [Some(Str), None],
	}

	TcpExchangeResult : {
		bytes_written : U64,
		bytes_read : U64,
		eof : Bool,
		data : Str,
		duration_ms : U64,
	}

	TcpExchangeBytesResult : {
		bytes_written : U64,
		bytes_read : U64,
		eof : Bool,
		data : List(U8),
		duration_ms : U64,
	}

	TcpHandle := [TcpHandle(U64)]

	TcpConnection : { handle : TcpHandle, peer : Str }

	TcpReadResult : { bytes_read : U64, eof : Bool, data : Str }
	TcpReadBytesResult : { bytes_read : U64, eof : Bool, data : List(U8) }

	## Path types.
	ResolvedPath : { root : Str, relative : Str, resolved : Str, exists : Bool }

	PathInfo : {
		path : Str,
		normalized : Str,
		dirname : Str,
		basename : Str,
		stem : Str,
		extension : Str,
		is_absolute : Bool,
	}

	## Unix and monotonic clock timestamp.
	Timestamp : {
		unix_seconds : I64,
		unix_millis : I64,
		unix_nanos : I64,
		monotonic_millis : I64,
		monotonic_nanos : I64,
	}

	## Extract raw numeric handle ID from a `TcpHandle`.
	tcp_handle_id : TcpHandle -> U64
	tcp_handle_id = |TcpHandle(id)| id

	## Render any `Error` as a human-readable diagnostic string.
	error_to_str : Error -> Str
	error_to_str = |err| match err {
		InvalidArgument(m) => "invalid_argument: ${m}"
		UnsupportedOperation(m) => "unsupported_operation: ${m}"
		Timeout(m) => "timeout: ${m}"
		LimitExceeded(m) => "limit_exceeded: ${m}"
		PathEscape(m) => "path_escape: ${m}"
		NotFound(m) => "not_found: ${m}"
		AlreadyExists(m) => "already_exists: ${m}"
		PermissionDenied(m) => "permission_denied: ${m}"
		NetworkError(m) => "network_error: ${m}"
		TlsError(m) => "tls_error: ${m}"
		IoError(m) => "io_error: ${m}"
		CommandSaturated(m) => "command_saturated: ${m}"
		ProcessError(m) => "process_error: ${m}"
		MultipartError(m) => "multipart_error: ${m}"
		ProtocolError(m) => "protocol_error: ${m}"
		Utf8Error(m) => "utf8_error: ${m}"
		HostDecodeError(m) => "host_decode_error: ${m}"
		Other(m) => m
	}

	## Parse a `"<code>: <detail>"` error string from `rf_effect` into a typed `Error`.
	parse_error : Str -> Error
	parse_error = |raw| match Str.split_first(raw, ": ") {
		Ok({ before, after }) => match before {
			"invalid_argument" => InvalidArgument(after)
			"unsupported_operation" => UnsupportedOperation(after)
			"timeout" => Timeout(after)
			"limit_exceeded" => LimitExceeded(after)
			"path_escape" => PathEscape(after)
			"not_found" => NotFound(after)
			"already_exists" => AlreadyExists(after)
			"permission_denied" => PermissionDenied(after)
			"network_error" => NetworkError(after)
			"tls_error" => TlsError(after)
			"io_error" => IoError(after)
			"process_error" => ProcessError(after)
			"command_saturated" => CommandSaturated(after)
			"multipart_error" => MultipartError(after)
			"protocol_error" => ProtocolError(after)
			"utf8_error" => Utf8Error(after)
			_ => Other(raw)
		}
		Err(_) => Other(raw)
	}

	## =====================================================================
	## RFC 4648 Base64 codec (pure Roc)
	## =====================================================================

	b64_char : U64 -> U8
	b64_char = |idx| {
		if idx < 26 {
			(65 + idx).to_u8_wrap()
		} else if idx < 52 {
			(97 + idx - 26).to_u8_wrap()
		} else if idx < 62 {
			(48 + idx - 52).to_u8_wrap()
		} else if idx == 62 {
			'+'
		} else {
			'/'
		}
	}

	b64_val : U8 -> I64
	b64_val = |c| {
		if c >= 'A' and c <= 'Z' {
			(c - 'A').to_u64().to_i64_wrap()
		} else if c >= 'a' and c <= 'z' {
			(c - 'a').to_u64().to_i64_wrap() + 26
		} else if c >= '0' and c <= '9' {
			(c - '0').to_u64().to_i64_wrap() + 52
		} else if c == '+' {
			62
		} else if c == '/' {
			63
		} else {
			-1
		}
	}

	byte_at : List(U8), U64 -> U8
	byte_at = |bytes, idx| match bytes.get(idx) {
		Ok(b) => b
		Err(_) => 0.U8
	}

	## Encode arbitrary bytes as standard RFC 4648 Base64.
	base64_encode : List(U8) -> Str
	base64_encode = |bytes| {
		n = List.len(bytes)
		if n == 0 {
			return ""
		}
		var $out = List.with_capacity(((n + 2) // 3) * 4)
		var $i = 0.U64
		while $i + 3 <= n {
			b0 = byte_at(bytes, $i).to_u64()
			b1 = byte_at(bytes, $i + 1).to_u64()
			b2 = byte_at(bytes, $i + 2).to_u64()
			v = (b0 * 65536) + (b1 * 256) + b2
			$out = $out
				.append(b64_char(v // 262144))
				.append(b64_char((v // 4096) % 64))
				.append(b64_char((v // 64) % 64))
				.append(b64_char(v % 64))
			$i = $i + 3
		}
		rem = n - $i
		if rem == 1 {
			b0 = byte_at(bytes, $i).to_u64()
			v = b0 * 65536
			$out = $out
				.append(b64_char(v // 262144))
				.append(b64_char((v // 4096) % 64))
				.append('=')
				.append('=')
		} else if rem == 2 {
			b0 = byte_at(bytes, $i).to_u64()
			b1 = byte_at(bytes, $i + 1).to_u64()
			v = (b0 * 65536) + (b1 * 256)
			$out = $out
				.append(b64_char(v // 262144))
				.append(b64_char((v // 4096) % 64))
				.append(b64_char((v // 64) % 64))
				.append('=')
		}
		Str.from_utf8_lossy($out)
	}

	## Strictly decode RFC 4648 Base64 into bytes.
	base64_decode : Str -> Try(List(U8), Error)
	base64_decode = |text| {
		bytes = Str.to_utf8(text)
		n = List.len(bytes)
		if n == 0 {
			return Ok([])
		}
		if n % 4 != 0 {
			return Err(HostDecodeError("base64 length must be a multiple of 4"))
		}
		var $out = List.with_capacity((n // 4) * 3)
		var $i = 0.U64
		while $i < n {
			is_last = $i + 4 == n
			c0 = bytes.get($i) ? |_| HostDecodeError("base64 index error")
			c1 = bytes.get($i + 1) ? |_| HostDecodeError("base64 index error")
			c2 = bytes.get($i + 2) ? |_| HostDecodeError("base64 index error")
			c3 = bytes.get($i + 3) ? |_| HostDecodeError("base64 index error")
			a = b64_val(c0)
			b = b64_val(c1)
			if a < 0 or b < 0 {
				return Err(HostDecodeError("invalid base64 character"))
			}
			au = a.to_u64_wrap()
			bu = b.to_u64_wrap()
			if c2 == '=' {
				if !is_last or c3 != '=' or (bu % 16) != 0 {
					return Err(HostDecodeError("invalid base64 padding"))
				}
				$out = $out.append(((au * 4) + (bu // 16)).to_u8_wrap())
			} else if c3 == '=' {
				c = b64_val(c2)
				if !is_last or c < 0 or (c % 4) != 0 {
					return Err(HostDecodeError("invalid base64 padding"))
				}
				cu = c.to_u64_wrap()
				$out = $out
					.append(((au * 4) + (bu // 16)).to_u8_wrap())
					.append((((bu % 16) * 16) + (cu // 4)).to_u8_wrap())
			} else {
				c = b64_val(c2)
				d = b64_val(c3)
				if c < 0 or d < 0 {
					return Err(HostDecodeError("invalid base64 character"))
				}
				cu = c.to_u64_wrap()
				du = d.to_u64_wrap()
				$out = $out
					.append(((au * 4) + (bu // 16)).to_u8_wrap())
					.append((((bu % 16) * 16) + (cu // 4)).to_u8_wrap())
					.append((((cu % 4) * 64) + du).to_u8_wrap())
			}
			$i = $i + 4
		}
		Ok($out)
	}

	## =====================================================================
	## RFC 8259 JSON encoder & parser (pure Roc)
	## =====================================================================

	hex_nibble : U8 -> U8
	hex_nibble = |v| if v < 10 {
		'0' + v
	} else {
		'a' + (v - 10)
	}

	## Encode a Roc `Str` as a quoted JSON string literal.
	json_escape_str : Str -> Str
	json_escape_str = |s| {
		bytes = Str.to_utf8(s)
		var $out = List.with_capacity(List.len(bytes) + 2).append('"')
		for b in bytes {
			if b == '"' {
				$out = $out.append('\\').append('"')
			} else if b == '\\' {
				$out = $out.append('\\').append('\\')
			} else if b == 8 {
				$out = $out.append('\\').append('b')
			} else if b == 12 {
				$out = $out.append('\\').append('f')
			} else if b == '\n' {
				$out = $out.append('\\').append('n')
			} else if b == '\r' {
				$out = $out.append('\\').append('r')
			} else if b == '\t' {
				$out = $out.append('\\').append('t')
			} else if b < 0x20 {
				hi = hex_nibble(b // 16)
				lo = hex_nibble(b % 16)
				$out = $out.append('\\').append('u').append('0').append('0').append(hi).append(lo)
			} else {
				$out = $out.append(b)
			}
		}
		$out = $out.append('"')
		Str.from_utf8_lossy($out)
	}

	json_bool : Bool -> Str
	json_bool = |v| if v {
		"true"
	} else {
		"false"
	}

	json_opt_str : [Some(Str), None] -> Str
	json_opt_str = |opt| match opt {
		Some(s) => json_escape_str(s)
		None => "null"
	}

	json_kv : Str, Str -> Str
	json_kv = |k, raw_v| "${json_escape_str(k)}:${raw_v}"

	json_obj : List(Str) -> Str
	json_obj = |fields| "{${Str.join_with(fields, ",")}}"

	json_arr : List(Str) -> Str
	json_arr = |items| "[${Str.join_with(items, ",")}]"

	json_str_list : List(Str) -> Str
	json_str_list = |items| json_arr(items.map(json_escape_str))

	json_headers : List(Header) -> Str
	json_headers = |items| json_arr(
		items.map(|h| json_obj([json_kv("name", json_escape_str(h.name)), json_kv("value", json_escape_str(h.value))])),
	)

	skip_ws : List(U8), U64 -> U64
	skip_ws = |bytes, start| {
		n = List.len(bytes)
		var $i = start
		while $i < n {
			b = byte_at(bytes, $i)
			if b == ' ' or b == '\t' or b == '\r' or b == '\n' {
				$i = $i + 1
			} else {
				return $i
			}
		}
		$i
	}

	hex_val : U8 -> I64
	hex_val = |c| {
		if c >= '0' and c <= '9' {
			(c - '0').to_u64().to_i64_wrap()
		} else if c >= 'a' and c <= 'f' {
			(c - 'a').to_u64().to_i64_wrap() + 10
		} else if c >= 'A' and c <= 'F' {
			(c - 'A').to_u64().to_i64_wrap() + 10
		} else {
			-1
		}
	}

	parse_hex4 : List(U8), U64 -> Try(U64, Error)
	parse_hex4 = |bytes, pos| {
		if pos + 4 > List.len(bytes) {
			return Err(HostDecodeError("truncated \\uXXXX escape in JSON"))
		}
		var $acc = 0.U64
		var $k = 0.U64
		while $k < 4 {
			c = bytes.get(pos + $k) ? |_| HostDecodeError("truncated hex")
			hv = hex_val(c)
			if hv < 0 {
				return Err(HostDecodeError("invalid hex digit in \\uXXXX escape"))
			}
			$acc = ($acc * 16) + hv.to_u64_wrap()
			$k = $k + 1
		}
		Ok($acc)
	}

	append_utf8_cp : List(U8), U64 -> List(U8)
	append_utf8_cp = |buf, cp| {
		if cp <= 0x7F {
			buf.append(cp.to_u8_wrap())
		} else if cp <= 0x7FF {
			buf
				.append((0xC0 + (cp // 64)).to_u8_wrap())
				.append((0x80 + (cp % 64)).to_u8_wrap())
		} else if cp <= 0xFFFF {
			buf
				.append((0xE0 + (cp // 4096)).to_u8_wrap())
				.append((0x80 + ((cp // 64) % 64)).to_u8_wrap())
				.append((0x80 + (cp % 64)).to_u8_wrap())
		} else {
			buf
				.append((0xF0 + (cp // 262144)).to_u8_wrap())
				.append((0x80 + ((cp // 4096) % 64)).to_u8_wrap())
				.append((0x80 + ((cp // 64) % 64)).to_u8_wrap())
				.append((0x80 + (cp % 64)).to_u8_wrap())
		}
	}

	parse_json_string : List(U8), U64 -> Try({ value : Str, next : U64 }, Error)
	parse_json_string = |bytes, start| {
		n = List.len(bytes)
		if start >= n {
			return Err(HostDecodeError("unexpected end of JSON string"))
		}
		first = bytes.get(start) ? |_| HostDecodeError("unexpected end")
		if first != '"' {
			return Err(HostDecodeError("expected '\"' starting JSON string"))
		}
		var $i = start + 1
		var $out = List.with_capacity(32)
		while $i < n {
			c = bytes.get($i) ? |_| HostDecodeError("index error")
			$i = $i + 1
			if c == '"' {
				s = Str.from_utf8($out) ? |_| HostDecodeError("invalid UTF-8 in JSON string")
				return Ok({ value: s, next: $i })
			}
			if c < 0x20 {
				return Err(HostDecodeError("unescaped control character in JSON string"))
			}
			if c != '\\' {
				$out = $out.append(c)
			} else {
				if $i >= n {
					return Err(HostDecodeError("unterminated escape in JSON string"))
				}
				esc = bytes.get($i) ? |_| HostDecodeError("index error")
				$i = $i + 1
				if esc == '"' {
					$out = $out.append('"')
				} else if esc == '\\' {
					$out = $out.append('\\')
				} else if esc == '/' {
					$out = $out.append('/')
				} else if esc == 'b' {
					$out = $out.append(8)
				} else if esc == 'f' {
					$out = $out.append(12)
				} else if esc == 'n' {
					$out = $out.append('\n')
				} else if esc == 'r' {
					$out = $out.append('\r')
				} else if esc == 't' {
					$out = $out.append('\t')
				} else if esc == 'u' {
					u1 = parse_hex4(bytes, $i)?
					$i = $i + 4
					if u1 >= 0xD800 and u1 <= 0xDBFF {
						if $i + 2 > n {
							return Err(HostDecodeError("unpaired high surrogate"))
						}
						b0 = bytes.get($i) ? |_| HostDecodeError("index error")
						b1 = bytes.get($i + 1) ? |_| HostDecodeError("index error")
						if b0 != '\\' or b1 != 'u' {
							return Err(HostDecodeError("expected low surrogate escape"))
						}
						$i = $i + 2
						u2 = parse_hex4(bytes, $i)?
						$i = $i + 4
						if u2 < 0xDC00 or u2 > 0xDFFF {
							return Err(HostDecodeError("invalid low surrogate"))
						}
						cp = 0x10000 + ((u1 - 0xD800) * 1024) + (u2 - 0xDC00)
						$out = append_utf8_cp($out, cp)
					} else if u1 >= 0xDC00 and u1 <= 0xDFFF {
						return Err(HostDecodeError("unexpected low surrogate"))
					} else {
						$out = append_utf8_cp($out, u1)
					}
				} else {
					return Err(HostDecodeError("invalid JSON escape sequence"))
				}
			}
		}
		Err(HostDecodeError("unterminated JSON string"))
	}

	parse_json_number : List(U8), U64 -> Try({ value : JsonValue, next : U64 }, Error)
	parse_json_number = |bytes, start| {
		n = List.len(bytes)
		var $i = start
		var $is_float = False
		if $i < n {
			c = bytes.get($i) ? |_| HostDecodeError("index error")
			if c == '-' {
				$i = $i + 1
			}
		}
		var $digits = 0.U64
		while $i < n {
			c = bytes.get($i) ? |_| HostDecodeError("index error")
			if c >= '0' and c <= '9' {
				$digits = $digits + 1
				$i = $i + 1
			} else {
				break
			}
		}
		if $digits == 0 {
			return Err(HostDecodeError("invalid JSON number"))
		}
		if $i < n {
			c = bytes.get($i) ? |_| HostDecodeError("index error")
			if c == '.' {
				$is_float = True
				$i = $i + 1
				var $fdigits = 0.U64
				while $i < n {
					fc = bytes.get($i) ? |_| HostDecodeError("index error")
					if fc >= '0' and fc <= '9' {
						$fdigits = $fdigits + 1
						$i = $i + 1
					} else {
						break
					}
				}
				if $fdigits == 0 {
					return Err(HostDecodeError("invalid JSON fraction"))
				}
			}
		}
		if $i < n {
			c = bytes.get($i) ? |_| HostDecodeError("index error")
			if c == 'e' or c == 'E' {
				$is_float = True
				$i = $i + 1
				if $i < n {
					sc = bytes.get($i) ? |_| HostDecodeError("index error")
					if sc == '+' or sc == '-' {
						$i = $i + 1
					}
				}
				var $edigits = 0.U64
				while $i < n {
					ec = bytes.get($i) ? |_| HostDecodeError("index error")
					if ec >= '0' and ec <= '9' {
						$edigits = $edigits + 1
						$i = $i + 1
					} else {
						break
					}
				}
				if $edigits == 0 {
					return Err(HostDecodeError("invalid JSON exponent"))
				}
			}
		}
		slice = List.sublist(bytes, { start, len: $i - start })
		num_str = Str.from_utf8_lossy(slice)
		if $is_float {
			Ok({ value: JFloat(num_str), next: $i })
		} else {
			match I64.from_str(num_str) {
				Ok(iv) => Ok({ value: JInt(iv), next: $i })
				Err(_) => Ok({ value: JFloat(num_str), next: $i })
			}
		}
	}

	match_literal : List(U8), U64, List(U8) -> Bool
	match_literal = |bytes, pos, lit| {
		llen = List.len(lit)
		if pos + llen > List.len(bytes) {
			return False
		}
		var $k = 0.U64
		while $k < llen {
			a = byte_at(bytes, pos + $k)
			b = byte_at(lit, $k)
			if a != b {
				return False
			}
			$k = $k + 1
		}
		True
	}

	parse_json_value : List(U8), U64, U64 -> Try({ value : JsonValue, next : U64 }, Error)
	parse_json_value = |bytes, start, depth| {
		if depth > 64 {
			return Err(HostDecodeError("JSON nesting depth exceeded"))
		}
		pos = skip_ws(bytes, start)
		n = List.len(bytes)
		if pos >= n {
			return Err(HostDecodeError("unexpected end of JSON"))
		}
		c = bytes.get(pos) ? |_| HostDecodeError("index error")
		if c == '"' {
			r = parse_json_string(bytes, pos)?
			Ok({ value: JStr(r.value), next: r.next })
		} else if c == '{' {
			var $i = skip_ws(bytes, pos + 1)
			var $items = []
			if $i < n {
				ch = bytes.get($i) ? |_| HostDecodeError("index error")
				if ch == '}' {
					return Ok({ value: JObj($items), next: $i + 1 })
				}
			}
			while True {
				$i = skip_ws(bytes, $i)
				kr = parse_json_string(bytes, $i)?
				$i = skip_ws(bytes, kr.next)
				if $i >= n {
					return Err(HostDecodeError("expected ':' in JSON object"))
				}
				colon = bytes.get($i) ? |_| HostDecodeError("index error")
				if colon != ':' {
					return Err(HostDecodeError("expected ':' in JSON object"))
				}
				vr = parse_json_value(bytes, $i + 1, depth + 1)?
				$items = $items.append({ key: kr.value, value: vr.value })
				$i = skip_ws(bytes, vr.next)
				if $i >= n {
					return Err(HostDecodeError("unterminated JSON object"))
				}
				sep = bytes.get($i) ? |_| HostDecodeError("index error")
				if sep == '}' {
					return Ok({ value: JObj($items), next: $i + 1 })
				} else if sep == ',' {
					$i = $i + 1
				} else {
					return Err(HostDecodeError("expected ',' or '}' in JSON object"))
				}
			}
		} else if c == '[' {
			var $i = skip_ws(bytes, pos + 1)
			var $items = []
			if $i < n {
				ch = bytes.get($i) ? |_| HostDecodeError("index error")
				if ch == ']' {
					return Ok({ value: JArr($items), next: $i + 1 })
				}
			}
			while True {
				vr = parse_json_value(bytes, $i, depth + 1)?
				$items = $items.append(vr.value)
				$i = skip_ws(bytes, vr.next)
				if $i >= n {
					return Err(HostDecodeError("unterminated JSON array"))
				}
				sep = bytes.get($i) ? |_| HostDecodeError("index error")
				if sep == ']' {
					return Ok({ value: JArr($items), next: $i + 1 })
				} else if sep == ',' {
					$i = $i + 1
				} else {
					return Err(HostDecodeError("expected ',' or ']' in JSON array"))
				}
			}
		} else if c == 't' and match_literal(bytes, pos, ['t', 'r', 'u', 'e']) {
			Ok({ value: JBool(True), next: pos + 4 })
		} else if c == 'f' and match_literal(bytes, pos, ['f', 'a', 'l', 's', 'e']) {
			Ok({ value: JBool(False), next: pos + 5 })
		} else if c == 'n' and match_literal(bytes, pos, ['n', 'u', 'l', 'l']) {
			Ok({ value: JNull, next: pos + 4 })
		} else if c == '-' or (c >= '0' and c <= '9') {
			parse_json_number(bytes, pos)
		} else {
			Err(HostDecodeError("unexpected token in JSON"))
		}
	}

	## Parse a UTF-8 JSON document into a `JsonValue`.
	json_parse : Str -> Try(JsonValue, Error)
	json_parse = |input| {
		bytes = Str.to_utf8(input)
		res = parse_json_value(bytes, 0, 0)?
		tail = skip_ws(bytes, res.next)
		if tail != List.len(bytes) {
			return Err(HostDecodeError("trailing tokens after JSON value"))
		}
		Ok(res.value)
	}

	## Decode the host `{"ok": value}` or `{"error": string}` envelope.
	decode_envelope : Str -> Try(JsonValue, Error)
	decode_envelope = |raw| {
		root = json_parse(raw)?
		match root {
			JObj(fields) => {
				for f in fields {
					if f.key == "error" {
						return match f.value {
							JStr(msg) => Err(parse_error(msg))
							_ => Err(HostDecodeError("host error field was not a string"))
						}
					}
				}
				for f in fields {
					if f.key == "ok" {
						return Ok(f.value)
					}
				}
				Err(HostDecodeError("host reply missing 'ok' or 'error' field"))
			}
			_ => Err(HostDecodeError("host reply was not a JSON object"))
		}
	}

	## =====================================================================
	## JSON object field extractors
	## =====================================================================

	jobj_find : JsonValue, Str -> Try(JsonValue, Error)
	jobj_find = |node, key| match node {
		JObj(fields) => {
			for f in fields {
				if f.key == key {
					return Ok(f.value)
				}
			}
			Err(HostDecodeError("missing field '${key}'"))
		}
		_ => Err(HostDecodeError("expected JSON object for field '${key}'"))
	}

	j_str : JsonValue, Str -> Try(Str, Error)
	j_str = |obj, key| {
		v = jobj_find(obj, key)?
		match v {
			JStr(s) => Ok(s)
			_ => Err(HostDecodeError("field '${key}' is not a string"))
		}
	}

	j_opt_str : JsonValue, Str -> Try([Some(Str), None], Error)
	j_opt_str = |obj, key| {
		v = jobj_find(obj, key)?
		match v {
			JNull => Ok(None)
			JStr(s) => Ok(Some(s))
			_ => Err(HostDecodeError("field '${key}' is not string or null"))
		}
	}

	j_bool : JsonValue, Str -> Try(Bool, Error)
	j_bool = |obj, key| {
		v = jobj_find(obj, key)?
		match v {
			JBool(b) => Ok(b)
			_ => Err(HostDecodeError("field '${key}' is not a boolean"))
		}
	}

	j_i64 : JsonValue, Str -> Try(I64, Error)
	j_i64 = |obj, key| {
		v = jobj_find(obj, key)?
		match v {
			JInt(i) => Ok(i)
			_ => Err(HostDecodeError("field '${key}' is not an integer"))
		}
	}

	j_opt_i64 : JsonValue, Str -> Try([Some(I64), None], Error)
	j_opt_i64 = |obj, key| {
		v = jobj_find(obj, key)?
		match v {
			JNull => Ok(None)
			JInt(i) => Ok(Some(i))
			_ => Err(HostDecodeError("field '${key}' is not integer or null"))
		}
	}

	j_u64 : JsonValue, Str -> Try(U64, Error)
	j_u64 = |obj, key| {
		i = j_i64(obj, key)?
		Ok(i.to_u64_try() ? |_| HostDecodeError("field '${key}' is negative"))
	}

	j_u16 : JsonValue, Str -> Try(U16, Error)
	j_u16 = |obj, key| {
		u = j_u64(obj, key)?
		Ok(u.to_u16_try() ? |_| HostDecodeError("field '${key}' exceeds U16"))
	}

	j_arr : JsonValue, Str -> Try(List(JsonValue), Error)
	j_arr = |obj, key| {
		v = jobj_find(obj, key)?
		match v {
			JArr(items) => Ok(items)
			_ => Err(HostDecodeError("field '${key}' is not an array"))
		}
	}

	j_headers : JsonValue, Str -> Try(List(Header), Error)
	j_headers = |obj, key| {
		items = j_arr(obj, key)?
		var $out = []
		for item in items {
			name = j_str(item, "name")?
			value = j_str(item, "value")?
			$out = $out.append({ name, value })
		}
		Ok($out)
	}

	parse_file_kind : Str -> FileKind
	parse_file_kind = |k| match k {
		"file" => File
		"dir" => Dir
		"symlink" => Symlink
		"none" => Missing
		_ => Other
	}

	perform_json! : Str, Str => Try(JsonValue, Error)
	perform_json! = |operation, payload| decode_envelope(Host.perform!(operation, payload))

	## =====================================================================
	## Domain 1: Bounded Outgoing HTTP(S) via libcurl
	## =====================================================================

	## Build an `HttpRequest` with safe defaults (no redirects, 5s connect,
	## 15s total deadline, 1 MiB response body cap, 64 KiB header cap).
	http_default_request : Str, Str -> HttpRequest
	http_default_request = |method, url| {
		method,
		url,
		headers: [],
		body: NoBody,
		connect_timeout_ms: 5000,
		timeout_ms: 15000,
		max_response_bytes: 1048576,
		max_header_bytes: 65536,
		follow_redirects: False,
		max_redirects: 0,
		ca_bundle: None,
	}

	encode_http_request : HttpRequest, Str -> Str
	encode_http_request = |req, response_encoding| {
		var $fields = [
			json_kv("method", json_escape_str(req.method)),
			json_kv("url", json_escape_str(req.url)),
			json_kv("headers", json_headers(req.headers)),
			json_kv("connect_timeout_ms", req.connect_timeout_ms.to_str()),
			json_kv("timeout_ms", req.timeout_ms.to_str()),
			json_kv("max_response_bytes", req.max_response_bytes.to_str()),
			json_kv("max_header_bytes", req.max_header_bytes.to_str()),
			json_kv("follow_redirects", json_bool(req.follow_redirects)),
			json_kv("max_redirects", req.max_redirects.to_str()),
			json_kv("ca_bundle", json_opt_str(req.ca_bundle)),
			json_kv("response_encoding", json_escape_str(response_encoding)),
		]
		match req.body {
			NoBody => {}
			TextBody(t) => {
				$fields = $fields.append(json_kv("body", json_escape_str(t)))
			}
			BytesBody(bs) => {
				$fields = $fields.append(json_kv("body_base64", json_escape_str(base64_encode(bs))))
			}
		}
		json_obj($fields)
	}

	decode_http_response_val : JsonValue -> Try(HttpResponse, Error)
	decode_http_response_val = |v| {
		status = j_u16(v, "status")?
		effective_url = j_str(v, "effective_url")?
		headers = j_headers(v, "headers")?
		body = j_str(v, "body")?
		bytes = j_u64(v, "bytes")?
		redirects = j_u64(v, "redirects")?
		duration_ms = j_u64(v, "duration_ms")?
		Ok({ status, effective_url, headers, body, bytes, redirects, duration_ms })
	}

	decode_http_bytes_response_val : JsonValue -> Try(HttpBytesResponse, Error)
	decode_http_bytes_response_val = |v| {
		status = j_u16(v, "status")?
		effective_url = j_str(v, "effective_url")?
		headers = j_headers(v, "headers")?
		b64 = j_str(v, "body_base64")?
		body = base64_decode(b64)?
		bytes = j_u64(v, "bytes")?
		redirects = j_u64(v, "redirects")?
		duration_ms = j_u64(v, "duration_ms")?
		Ok({ status, effective_url, headers, body, bytes, redirects, duration_ms })
	}

	decode_http_response : Str -> Try(HttpResponse, Error)
	decode_http_response = |raw| {
		v = decode_envelope(raw)?
		decode_http_response_val(v)
	}

	decode_http_bytes_response : Str -> Try(HttpBytesResponse, Error)
	decode_http_bytes_response = |raw| {
		v = decode_envelope(raw)?
		decode_http_bytes_response_val(v)
	}

	## Perform a bounded HTTP(S) request expecting a UTF-8 response body.
	http_request! : HttpRequest => Try(HttpResponse, Error)
	http_request! = |req| {
		v = perform_json!("http.request", encode_http_request(req, "utf8"))?
		decode_http_response_val(v)
	}

	## Perform a bounded HTTP(S) request returning raw response bytes.
	http_request_bytes! : HttpRequest => Try(HttpBytesResponse, Error)
	http_request_bytes! = |req| {
		v = perform_json!("http.request", encode_http_request(req, "base64"))?
		decode_http_bytes_response_val(v)
	}

	## Perform a bounded HTTP(S) GET with default timeouts, byte caps, and no redirects.
	http_get! : Str => Try(HttpResponse, Error)
	http_get! = |url| http_request!(http_default_request("GET", url))

	## =====================================================================
	## Domain 2: Rooted Filesystem, Upload Staging & Range Download Helpers
	## =====================================================================

	decode_file_read_text : Str -> Try(FileReadText, Error)
	decode_file_read_text = |raw| {
		v = decode_envelope(raw)?
		path = j_str(v, "path")?
		content = j_str(v, "content")?
		bytes = j_u64(v, "bytes")?
		mtime_ms = j_i64(v, "mtime_ms")?
		Ok({ path, content, bytes, mtime_ms })
	}

	decode_file_read_bytes : Str -> Try(FileReadBytes, Error)
	decode_file_read_bytes = |raw| {
		v = decode_envelope(raw)?
		path = j_str(v, "path")?
		b64 = j_str(v, "content_base64")?
		content = base64_decode(b64)?
		bytes = j_u64(v, "bytes")?
		mtime_ms = j_i64(v, "mtime_ms")?
		Ok({ path, content, bytes, mtime_ms })
	}

	decode_file_write : Str -> Try(FileWriteResult, Error)
	decode_file_write = |raw| {
		v = decode_envelope(raw)?
		path = j_str(v, "path")?
		bytes = j_u64(v, "bytes")?
		Ok({ path, bytes })
	}

	decode_file_stat : Str -> Try(FileStat, Error)
	decode_file_stat = |raw| {
		v = decode_envelope(raw)?
		exists = j_bool(v, "exists")?
		kind_s = j_str(v, "kind")?
		size = j_u64(v, "size")?
		mtime_ms = j_i64(v, "mtime_ms")?
		Ok({ exists, kind: parse_file_kind(kind_s), size, mtime_ms })
	}

	decode_dir_entries : Str -> Try(List(DirEntry), Error)
	decode_dir_entries = |raw| {
		v = decode_envelope(raw)?
		items = j_arr(v, "entries")?
		var $out = []
		for item in items {
			name = j_str(item, "name")?
			kind_s = j_str(item, "kind")?
			size = j_u64(item, "size")?
			mtime_ms = j_i64(item, "mtime_ms")?
			$out = $out.append({ name, kind: parse_file_kind(kind_s), size, mtime_ms })
		}
		Ok($out)
	}

	## Read a UTF-8 regular file strictly inside `root` up to `max_bytes`.
	fs_read_text! : { root : Str, path : Str, max_bytes : U64 } => Try(FileReadText, Error)
	fs_read_text! = |args| {
		payload = json_obj([
			json_kv("root", json_escape_str(args.root)),
			json_kv("path", json_escape_str(args.path)),
			json_kv("max_bytes", args.max_bytes.to_str()),
			json_kv("encoding", json_escape_str("utf8")),
		])
		decode_file_read_text(Host.perform!("fs.read", payload))
	}

	## Read arbitrary bytes from a regular file strictly inside `root`.
	fs_read_bytes! : { root : Str, path : Str, max_bytes : U64 } => Try(FileReadBytes, Error)
	fs_read_bytes! = |args| {
		payload = json_obj([
			json_kv("root", json_escape_str(args.root)),
			json_kv("path", json_escape_str(args.path)),
			json_kv("max_bytes", args.max_bytes.to_str()),
			json_kv("encoding", json_escape_str("base64")),
		])
		decode_file_read_bytes(Host.perform!("fs.read", payload))
	}

	## Atomically write UTF-8 text to a rooted path.
	fs_write_text! : {
		root : Str,
		path : Str,
		content : Str,
		max_bytes : U64,
		create_dirs : Bool,
		overwrite : Bool,
		sync : Bool,
	} => Try(FileWriteResult, Error)
	fs_write_text! = |args| {
		payload = json_obj([
			json_kv("root", json_escape_str(args.root)),
			json_kv("path", json_escape_str(args.path)),
			json_kv("content", json_escape_str(args.content)),
			json_kv("max_bytes", args.max_bytes.to_str()),
			json_kv("create_dirs", json_bool(args.create_dirs)),
			json_kv("overwrite", json_bool(args.overwrite)),
			json_kv("sync", json_bool(args.sync)),
		])
		decode_file_write(Host.perform!("fs.write", payload))
	}

	## Atomically write raw bytes to a rooted path.
	fs_write_bytes! : {
		root : Str,
		path : Str,
		content : List(U8),
		max_bytes : U64,
		create_dirs : Bool,
		overwrite : Bool,
		sync : Bool,
	} => Try(FileWriteResult, Error)
	fs_write_bytes! = |args| {
		payload = json_obj([
			json_kv("root", json_escape_str(args.root)),
			json_kv("path", json_escape_str(args.path)),
			json_kv("content_base64", json_escape_str(base64_encode(args.content))),
			json_kv("max_bytes", args.max_bytes.to_str()),
			json_kv("create_dirs", json_bool(args.create_dirs)),
			json_kv("overwrite", json_bool(args.overwrite)),
			json_kv("sync", json_bool(args.sync)),
		])
		decode_file_write(Host.perform!("fs.write", payload))
	}

	## Inspect rooted metadata without following symlinks.
	fs_stat! : { root : Str, path : Str } => Try(FileStat, Error)
	fs_stat! = |args| {
		payload = json_obj([
			json_kv("root", json_escape_str(args.root)),
			json_kv("path", json_escape_str(args.path)),
		])
		decode_file_stat(Host.perform!("fs.stat", payload))
	}

	## List entries in a rooted directory up to `max_entries` (sorted by name).
	fs_list! : { root : Str, path : Str, max_entries : U64 } => Try(List(DirEntry), Error)
	fs_list! = |args| {
		payload = json_obj([
			json_kv("root", json_escape_str(args.root)),
			json_kv("path", json_escape_str(args.path)),
			json_kv("max_entries", args.max_entries.to_str()),
		])
		decode_dir_entries(Host.perform!("fs.list", payload))
	}

	## Create an empty directory inside a configured root. Its parent must exist.
	fs_mkdir! : { root : OsPath, path : OsPath } => Try({}, Error)
	fs_mkdir! = |args| {
		_ = perform_json!("fs.mkdir", json_obj([json_kv("root", json_os_path(args.root)), json_kv("path", json_os_path(args.path))]))?
		Ok({})
	}

	change_name! : Str, { root : OsPath, path : OsPath, to : OsPath } => Try({}, Error)
	change_name! = |op, args| {
		_ = perform_json!(op, json_obj([json_kv("root", json_os_path(args.root)), json_kv("path", json_os_path(args.path)), json_kv("to", json_os_path(args.to))]))?
		Ok({})
	}

	fs_rename! : { root : OsPath, path : OsPath, to : OsPath } => Try({}, Error)
	fs_rename! = |args| change_name!("fs.rename", args)

	fs_hard_link! : { root : OsPath, path : OsPath, to : OsPath } => Try({}, Error)
	fs_hard_link! = |args| change_name!("fs.hard_link", args)

	host_info! : () => Try({ arch : Str, os : Str, executable : Str }, Error)
	host_info! = || {
		v = perform_json!("env.host", "{}")?
		arch = j_str(v, "arch")?
		os = j_str(v, "os")?
		executable = j_str(v, "executable")?
		Ok({ arch, os, executable })
	}

	## A reader keeps its original open file across reads and renames.
	FileReader := [FileReader(U64)]
	ReaderChunk : { bytes : List(U8), end : Bool }

	file_open_reader! : { root : OsPath, path : OsPath } => Try(FileReader, Error)
	file_open_reader! = |args| {
		v = perform_json!("file.open_reader", json_obj([json_kv("root", json_os_path(args.root)), json_kv("path", json_os_path(args.path))]))?
		Ok(FileReader(j_u64(v, "reader")?))
	}

	file_pull! : Str, FileReader, U64 => Try(ReaderChunk, Error)
	file_pull! = |op, FileReader(id), max_bytes| {
		v = perform_json!(op, Encoding.Json.to_str({ reader: id, max_bytes }))?
		bytes = base64_decode(j_str(v, "body")?)?
		end = j_bool(v, "end")?
		Ok({ bytes, end })
	}

	file_read! : FileReader, U64 => Try(ReaderChunk, Error)
	file_read! = |reader, max_bytes| file_pull!("file.read", reader, max_bytes)

	## Return at most max_bytes from the current line, including its newline.
	file_read_line! : FileReader, U64 => Try(ReaderChunk, Error)
	file_read_line! = |reader, max_bytes| file_pull!("file.read_line", reader, max_bytes)

	file_close! : FileReader => Try({}, Error)
	file_close! = |FileReader(id)| {
		_ = perform_json!("file.close", Encoding.Json.to_str({ reader: id }))?
		Ok({})
	}

	## Remove a file or directory tree below the root. A limit/error can leave a partly removed tree.
	fs_delete_all! : { root : OsPath, path : OsPath, max_entries : U64 } => Try({}, Error)
	fs_delete_all! = |args| {
		_ = perform_json!("fs.delete_tree", json_obj([json_kv("root", json_os_path(args.root)), json_kv("path", json_os_path(args.path)), json_kv("max_entries", args.max_entries.to_str())]))?
		Ok({})
	}

	## Delete a regular file (or empty dir when `remove_empty_dir` is True) inside `root`.
	fs_delete! : { root : Str, path : Str, remove_empty_dir : Bool } => Try({}, Error)
	fs_delete! = |args| {
		payload = json_obj([
			json_kv("root", json_escape_str(args.root)),
			json_kv("path", json_escape_str(args.path)),
			json_kv("remove_empty_dir", json_bool(args.remove_empty_dir)),
		])
		_ = perform_json!("fs.delete", payload)?
		Ok({})
	}

	## Upload staging helpers.

	decode_staged_upload : Str -> Try(StagedUpload, Error)
	decode_staged_upload = |raw| {
		v = decode_envelope(raw)?
		id = j_str(v, "id")?
		staged_filename = j_str(v, "staged_filename")?
		safe_name = j_str(v, "safe_name")?
		content_type = j_str(v, "content_type")?
		bytes = j_u64(v, "bytes")?
		sha256 = j_str(v, "sha256")?
		Ok({ id, staged_filename, safe_name, content_type, bytes, sha256 })
	}

	decode_committed_upload : Str -> Try(CommittedUpload, Error)
	decode_committed_upload = |raw| {
		v = decode_envelope(raw)?
		path = j_str(v, "path")?
		bytes = j_u64(v, "bytes")?
		sha256 = j_str(v, "sha256")?
		Ok({ path, bytes, sha256 })
	}

	decode_cleanup_result : Str -> Try(CleanupResult, Error)
	decode_cleanup_result = |raw| {
		v = decode_envelope(raw)?
		deleted = j_u64(v, "deleted")?
		scanned = j_u64(v, "scanned")?
		Ok({ deleted, scanned })
	}

	## Stage raw upload bytes into `staging_root` with random ID and SHA-256 digest.
	fs_stage_upload_bytes! : {
		staging_root : Str,
		content : List(U8),
		original_filename : Str,
		content_type : Str,
		max_bytes : U64,
		allowed_extensions : List(Str),
	} => Try(StagedUpload, Error)
	fs_stage_upload_bytes! = |args| {
		payload = json_obj([
			json_kv("staging_root", json_escape_str(args.staging_root)),
			json_kv("content_base64", json_escape_str(base64_encode(args.content))),
			json_kv("original_filename", json_escape_str(args.original_filename)),
			json_kv("content_type", json_escape_str(args.content_type)),
			json_kv("max_bytes", args.max_bytes.to_str()),
			json_kv("allowed_extensions", json_str_list(args.allowed_extensions)),
		])
		decode_staged_upload(Host.perform!("fs.stage_upload", payload))
	}

	## Stage UTF-8 text upload into `staging_root`.
	fs_stage_upload_text! : {
		staging_root : Str,
		content : Str,
		original_filename : Str,
		content_type : Str,
		max_bytes : U64,
		allowed_extensions : List(Str),
	} => Try(StagedUpload, Error)
	fs_stage_upload_text! = |args| {
		payload = json_obj([
			json_kv("staging_root", json_escape_str(args.staging_root)),
			json_kv("content", json_escape_str(args.content)),
			json_kv("original_filename", json_escape_str(args.original_filename)),
			json_kv("content_type", json_escape_str(args.content_type)),
			json_kv("max_bytes", args.max_bytes.to_str()),
			json_kv("allowed_extensions", json_str_list(args.allowed_extensions)),
		])
		decode_staged_upload(Host.perform!("fs.stage_upload", payload))
	}

	## Atomically promote a staged upload into `dest_root`/`dest_path` with optional SHA-256 check.
	fs_commit_upload! : {
		staging_root : Str,
		id : Str,
		dest_root : Str,
		dest_path : Str,
		expected_sha256 : [Some(Str), None],
		overwrite : Bool,
		create_dirs : Bool,
	} => Try(CommittedUpload, Error)
	fs_commit_upload! = |args| {
		payload = json_obj([
			json_kv("staging_root", json_escape_str(args.staging_root)),
			json_kv("id", json_escape_str(args.id)),
			json_kv("dest_root", json_escape_str(args.dest_root)),
			json_kv("dest_path", json_escape_str(args.dest_path)),
			json_kv("expected_sha256", json_opt_str(args.expected_sha256)),
			json_kv("overwrite", json_bool(args.overwrite)),
			json_kv("create_dirs", json_bool(args.create_dirs)),
		])
		decode_committed_upload(Host.perform!("fs.commit_upload", payload))
	}

	## Remove a staged upload by ID.
	fs_discard_upload! : { staging_root : Str, id : Str } => Try({}, Error)
	fs_discard_upload! = |args| {
		payload = json_obj([
			json_kv("staging_root", json_escape_str(args.staging_root)),
			json_kv("id", json_escape_str(args.id)),
		])
		_ = perform_json!("fs.discard_upload", payload)?
		Ok({})
	}

	## Clean up stale `.part` staged files older than `max_age_ms`.
	fs_cleanup_uploads! : { staging_root : Str, max_age_ms : U64, max_delete : U64 } => Try(CleanupResult, Error)
	fs_cleanup_uploads! = |args| {
		payload = json_obj([
			json_kv("staging_root", json_escape_str(args.staging_root)),
			json_kv("max_age_ms", args.max_age_ms.to_str()),
			json_kv("max_delete", args.max_delete.to_str()),
		])
		decode_cleanup_result(Host.perform!("fs.cleanup_uploads", payload))
	}

	## Authorized RFC 9110 Range Download helpers.

	range_download_default_request : Str, Str -> RangeDownloadRequest
	range_download_default_request = |root, path| {
		root,
		path,
		range_header: None,
		if_range: None,
		if_none_match: None,
		max_chunk_bytes: 1048576,
		content_type: "application/octet-stream",
		download_name: None,
		inline: False,
		head_only: False,
		clamp_range: False,
	}

	decode_range_download : Str -> Try(RangeDownload, Error)
	decode_range_download = |raw| {
		v = decode_envelope(raw)?
		status = j_u16(v, "status")?
		start = j_u64(v, "start")?
		end = j_u64(v, "end")?
		bytes = j_u64(v, "bytes")?
		content_length = j_u64(v, "content_length")?
		total_size = j_u64(v, "total_size")?
		content_range = j_opt_str(v, "content_range")?
		accept_ranges = j_str(v, "accept_ranges")?
		etag = j_str(v, "etag")?
		mtime_ms = j_i64(v, "mtime_ms")?
		content_type = j_str(v, "content_type")?
		content_disposition = j_opt_str(v, "content_disposition")?
		b64 = j_str(v, "body_base64")?
		body = base64_decode(b64)?
		Ok({
			status,
			start,
			end,
			bytes,
			content_length,
			total_size,
			content_range,
			accept_ranges,
			etag,
			mtime_ms,
			content_type,
			content_disposition,
			body,
		})
	}

	## Serve a bounded byte range, full file, HEAD metadata, or 304/416 response
	## for an application-authorized rooted file.
	fs_range_download! : RangeDownloadRequest => Try(RangeDownload, Error)
	fs_range_download! = |req| {
		payload = json_obj([
			json_kv("root", json_escape_str(req.root)),
			json_kv("path", json_escape_str(req.path)),
			json_kv("range_header", json_opt_str(req.range_header)),
			json_kv("if_range", json_opt_str(req.if_range)),
			json_kv("if_none_match", json_opt_str(req.if_none_match)),
			json_kv("max_chunk_bytes", req.max_chunk_bytes.to_str()),
			json_kv("content_type", json_escape_str(req.content_type)),
			json_kv("download_name", json_opt_str(req.download_name)),
			json_kv("inline", json_bool(req.inline)),
			json_kv("head_only", json_bool(req.head_only)),
			json_kv("clamp_range", json_bool(req.clamp_range)),
		])
		decode_range_download(Host.perform!("fs.range_download", payload))
	}

	## Build RFC 9110 response headers from a `RangeDownload` result.
	range_download_headers : RangeDownload -> List(Header)
	range_download_headers = |dl| {
		var $hdrs = [
			{ name: "accept-ranges", value: dl.accept_ranges },
			{ name: "etag", value: dl.etag },
		]
		if dl.status != 304 and dl.status != 416 {
			$hdrs = $hdrs.append({ name: "content-type", value: dl.content_type })
		}
		match dl.content_range {
			Some(cr) => {
				$hdrs = $hdrs.append({ name: "content-range", value: cr })
			}
			None => {}
		}
		match dl.content_disposition {
			Some(cd) => {
				if dl.status != 304 and dl.status != 416 {
					$hdrs = $hdrs.append({ name: "content-disposition", value: cd })
				}
			}
			None => {}
		}
		$hdrs
	}

	## Convert a `RangeDownload` into a `ResponseMessage` compatible with `Web.reply`.
	range_download_message : RangeDownload -> ResponseMessage
	range_download_message = |dl| {
		status: dl.status,
		headers: range_download_headers(dl),
		body: dl.body,
	}

	## =====================================================================
	## Domain 3: Bounded RFC 7578 Multipart Form-Data Parser
	## =====================================================================

	decode_multipart_form : Str -> Try(MultipartForm, Error)
	decode_multipart_form = |raw| {
		v = decode_envelope(raw)?
		boundary = j_str(v, "boundary")?
		raw_parts = j_arr(v, "parts")?
		var $parts = []
		for item in raw_parts {
			name = j_str(item, "name")?
			filename = j_opt_str(item, "filename")?
			content_type = j_str(item, "content_type")?
			headers = j_headers(item, "headers")?
			bytes = j_u64(item, "bytes")?
			text = j_opt_str(item, "text")?
			b64 = j_str(item, "data_base64")?
			data = base64_decode(b64)?
			$parts = $parts.append({ name, filename, content_type, headers, bytes, text, data })
		}
		Ok({ boundary, parts: $parts })
	}

	## Parse a binary `multipart/form-data` request body under strict caps.
	multipart_parse! : {
		content_type : Str,
		body : List(U8),
		max_body_bytes : U64,
		max_parts : U64,
		max_header_bytes : U64,
		max_part_bytes : U64,
	} => Try(MultipartForm, Error)
	multipart_parse! = |args| {
		payload = json_obj([
			json_kv("content_type", json_escape_str(args.content_type)),
			json_kv("body_base64", json_escape_str(base64_encode(args.body))),
			json_kv("max_body_bytes", args.max_body_bytes.to_str()),
			json_kv("max_parts", args.max_parts.to_str()),
			json_kv("max_header_bytes", args.max_header_bytes.to_str()),
			json_kv("max_part_bytes", args.max_part_bytes.to_str()),
		])
		decode_multipart_form(Host.perform!("multipart.parse", payload))
	}

	## =====================================================================
	## Domain 4: Bounded Command Execution (argv-only, no shell)
	## =====================================================================

	## Build a `CmdRequest` with safe defaults (clean env, no PATH search,
	## 5s deadline, 256 KiB stdout/stderr caps, fail on output overflow).
	cmd_default_request : Str, List(Str) -> CmdRequest
	cmd_default_request = |program, args| {
		program,
		args,
		cwd: None,
		cwd_root: None,
		env: [],
		inherit_env: False,
		search_path: False,
		stdin: NoStdin,
		timeout_ms: 5000,
		max_stdout_bytes: 262144,
		max_stderr_bytes: 262144,
		truncate_output: False,
	}

	encode_cmd_request : CmdRequest, Str -> Str
	encode_cmd_request = |req, encoding| {
		var $fields = [
			json_kv("program", json_escape_str(req.program)),
			json_kv("args", json_str_list(req.args)),
			json_kv("cwd", json_opt_str(req.cwd)),
			json_kv("cwd_root", json_opt_str(req.cwd_root)),
			json_kv("env", json_headers(req.env)),
			json_kv("inherit_env", json_bool(req.inherit_env)),
			json_kv("search_path", json_bool(req.search_path)),
			json_kv("timeout_ms", req.timeout_ms.to_str()),
			json_kv("max_stdout_bytes", req.max_stdout_bytes.to_str()),
			json_kv("max_stderr_bytes", req.max_stderr_bytes.to_str()),
			json_kv("truncate_output", json_bool(req.truncate_output)),
			json_kv("encoding", json_escape_str(encoding)),
		]
		match req.stdin {
			NoStdin => {}
			TextStdin(t) => {
				$fields = $fields.append(json_kv("stdin", json_escape_str(t)))
			}
			BytesStdin(bs) => {
				$fields = $fields.append(json_kv("stdin_base64", json_escape_str(base64_encode(bs))))
			}
		}
		json_obj($fields)
	}

	decode_cmd_result : Str -> Try(CmdResult, Error)
	decode_cmd_result = |raw| {
		v = decode_envelope(raw)?
		exit_code = j_i64(v, "exit_code")?
		signal = j_opt_i64(v, "signal")?
		stdout = j_str(v, "stdout")?
		stderr = j_str(v, "stderr")?
		stdout_truncated = j_bool(v, "stdout_truncated")?
		stderr_truncated = j_bool(v, "stderr_truncated")?
		duration_ms = j_u64(v, "duration_ms")?
		Ok({ exit_code, signal, stdout, stderr, stdout_truncated, stderr_truncated, duration_ms })
	}

	decode_cmd_bytes_result : Str -> Try(CmdBytesResult, Error)
	decode_cmd_bytes_result = |raw| {
		v = decode_envelope(raw)?
		exit_code = j_i64(v, "exit_code")?
		signal = j_opt_i64(v, "signal")?
		out_b64 = j_str(v, "stdout_base64")?
		err_b64 = j_str(v, "stderr_base64")?
		stdout = base64_decode(out_b64)?
		stderr = base64_decode(err_b64)?
		stdout_truncated = j_bool(v, "stdout_truncated")?
		stderr_truncated = j_bool(v, "stderr_truncated")?
		duration_ms = j_u64(v, "duration_ms")?
		Ok({ exit_code, signal, stdout, stderr, stdout_truncated, stderr_truncated, duration_ms })
	}

	## Execute a command directly via argv expecting UTF-8 stdout/stderr.
	cmd_run! : CmdRequest => Try(CmdResult, Error)
	cmd_run! = |req| decode_cmd_result(Host.perform!("cmd.run", encode_cmd_request(req, "utf8")))

	## Execute a command directly via argv returning raw stdout/stderr bytes.
	cmd_run_bytes! : CmdRequest => Try(CmdBytesResult, Error)
	cmd_run_bytes! = |req| decode_cmd_bytes_result(Host.perform!("cmd.run", encode_cmd_request(req, "base64")))

	## =====================================================================
	## Domain 5: Bounded TCP Client
	## =====================================================================

	## Build a `TcpExchangeRequest` with safe defaults (5s connect, 10s I/O,
	## 256 KiB read cap, shutdown-write enabled, read until EOF).
	tcp_default_exchange : Str, U16 -> TcpExchangeRequest
	tcp_default_exchange = |host, port| {
		host,
		port,
		data: EmptyTcp,
		connect_timeout_ms: 5000,
		timeout_ms: 10000,
		max_read_bytes: 262144,
		shutdown_write: True,
		read_until_eof: True,
		delimiter: None,
	}

	encode_tcp_exchange : TcpExchangeRequest, Str -> Str
	encode_tcp_exchange = |req, encoding| {
		var $fields = [
			json_kv("host", json_escape_str(req.host)),
			json_kv("port", req.port.to_str()),
			json_kv("connect_timeout_ms", req.connect_timeout_ms.to_str()),
			json_kv("timeout_ms", req.timeout_ms.to_str()),
			json_kv("max_read_bytes", req.max_read_bytes.to_str()),
			json_kv("shutdown_write", json_bool(req.shutdown_write)),
			json_kv("read_until_eof", json_bool(req.read_until_eof)),
			json_kv("delimiter", json_opt_str(req.delimiter)),
			json_kv("encoding", json_escape_str(encoding)),
		]
		match req.data {
			EmptyTcp => {}
			TextTcp(t) => {
				$fields = $fields.append(json_kv("data", json_escape_str(t)))
			}
			BytesTcp(bs) => {
				$fields = $fields.append(json_kv("data_base64", json_escape_str(base64_encode(bs))))
			}
		}
		json_obj($fields)
	}

	decode_tcp_exchange_result : Str -> Try(TcpExchangeResult, Error)
	decode_tcp_exchange_result = |raw| {
		v = decode_envelope(raw)?
		bytes_written = j_u64(v, "bytes_written")?
		bytes_read = j_u64(v, "bytes_read")?
		eof = j_bool(v, "eof")?
		data = j_str(v, "data")?
		duration_ms = j_u64(v, "duration_ms")?
		Ok({ bytes_written, bytes_read, eof, data, duration_ms })
	}

	decode_tcp_exchange_bytes_result : Str -> Try(TcpExchangeBytesResult, Error)
	decode_tcp_exchange_bytes_result = |raw| {
		v = decode_envelope(raw)?
		bytes_written = j_u64(v, "bytes_written")?
		bytes_read = j_u64(v, "bytes_read")?
		eof = j_bool(v, "eof")?
		b64 = j_str(v, "data_base64")?
		data = base64_decode(b64)?
		duration_ms = j_u64(v, "duration_ms")?
		Ok({ bytes_written, bytes_read, eof, data, duration_ms })
	}

	decode_tcp_read_result : Str -> Try(TcpReadResult, Error)
	decode_tcp_read_result = |raw| {
		v = decode_envelope(raw)?
		bytes_read = j_u64(v, "bytes_read")?
		eof = j_bool(v, "eof")?
		data = j_str(v, "data")?
		Ok({ bytes_read, eof, data })
	}

	decode_tcp_read_bytes_result : Str -> Try(TcpReadBytesResult, Error)
	decode_tcp_read_bytes_result = |raw| {
		v = decode_envelope(raw)?
		bytes_read = j_u64(v, "bytes_read")?
		eof = j_bool(v, "eof")?
		b64 = j_str(v, "data_base64")?
		data = base64_decode(b64)?
		Ok({ bytes_read, eof, data })
	}

	## Perform a leak-proof one-shot TCP exchange expecting UTF-8 output.
	tcp_exchange! : TcpExchangeRequest => Try(TcpExchangeResult, Error)
	tcp_exchange! = |req| decode_tcp_exchange_result(Host.perform!("tcp.exchange", encode_tcp_exchange(req, "utf8")))

	## Perform a leak-proof one-shot TCP exchange returning raw bytes.
	tcp_exchange_bytes! : TcpExchangeRequest => Try(TcpExchangeBytesResult, Error)
	tcp_exchange_bytes! = |req| decode_tcp_exchange_bytes_result(Host.perform!("tcp.exchange", encode_tcp_exchange(req, "base64")))

	## Open a bounded handle-based TCP connection (caller must call `tcp_close!`).
	tcp_connect! : { host : Str, port : U16, connect_timeout_ms : U64 } => Try(TcpConnection, Error)
	tcp_connect! = |args| {
		payload = json_obj([
			json_kv("host", json_escape_str(args.host)),
			json_kv("port", args.port.to_str()),
			json_kv("connect_timeout_ms", args.connect_timeout_ms.to_str()),
		])
		v = perform_json!("tcp.connect", payload)?
		hid = j_u64(v, "handle")?
		peer = j_str(v, "peer")?
		Ok({ handle: TcpHandle(hid), peer })
	}

	## Write UTF-8 text to an open TCP handle.
	tcp_write_text! : { handle : TcpHandle, data : Str, timeout_ms : U64, shutdown_write : Bool } => Try(U64, Error)
	tcp_write_text! = |args| {
		payload = json_obj([
			json_kv("handle", tcp_handle_id(args.handle).to_str()),
			json_kv("data", json_escape_str(args.data)),
			json_kv("timeout_ms", args.timeout_ms.to_str()),
			json_kv("shutdown_write", json_bool(args.shutdown_write)),
		])
		v = perform_json!("tcp.write", payload)?
		j_u64(v, "bytes_written")
	}

	## Write raw bytes to an open TCP handle.
	tcp_write_bytes! : { handle : TcpHandle, data : List(U8), timeout_ms : U64, shutdown_write : Bool } => Try(U64, Error)
	tcp_write_bytes! = |args| {
		payload = json_obj([
			json_kv("handle", tcp_handle_id(args.handle).to_str()),
			json_kv("data_base64", json_escape_str(base64_encode(args.data))),
			json_kv("timeout_ms", args.timeout_ms.to_str()),
			json_kv("shutdown_write", json_bool(args.shutdown_write)),
		])
		v = perform_json!("tcp.write", payload)?
		j_u64(v, "bytes_written")
	}

	## Read bounded UTF-8 text from an open TCP handle (with optional delimiter).
	tcp_read_text! : {
		handle : TcpHandle,
		max_bytes : U64,
		timeout_ms : U64,
		read_until_eof : Bool,
		delimiter : [Some(Str), None],
	} => Try(TcpReadResult, Error)
	tcp_read_text! = |args| {
		payload = json_obj([
			json_kv("handle", tcp_handle_id(args.handle).to_str()),
			json_kv("max_bytes", args.max_bytes.to_str()),
			json_kv("timeout_ms", args.timeout_ms.to_str()),
			json_kv("read_until_eof", json_bool(args.read_until_eof)),
			json_kv("delimiter", json_opt_str(args.delimiter)),
			json_kv("encoding", json_escape_str("utf8")),
		])
		decode_tcp_read_result(Host.perform!("tcp.read", payload))
	}

	## Read bounded raw bytes from an open TCP handle (with optional delimiter).
	tcp_read_bytes! : {
		handle : TcpHandle,
		max_bytes : U64,
		timeout_ms : U64,
		read_until_eof : Bool,
		delimiter : [Some(Str), None],
	} => Try(TcpReadBytesResult, Error)
	tcp_read_bytes! = |args| {
		payload = json_obj([
			json_kv("handle", tcp_handle_id(args.handle).to_str()),
			json_kv("max_bytes", args.max_bytes.to_str()),
			json_kv("timeout_ms", args.timeout_ms.to_str()),
			json_kv("read_until_eof", json_bool(args.read_until_eof)),
			json_kv("delimiter", json_opt_str(args.delimiter)),
			json_kv("encoding", json_escape_str("base64")),
		])
		decode_tcp_read_bytes_result(Host.perform!("tcp.read", payload))
	}

	## Close an open TCP handle.
	tcp_close! : TcpHandle => Try({}, Error)
	tcp_close! = |handle| {
		payload = json_obj([json_kv("handle", tcp_handle_id(handle).to_str())])
		_ = perform_json!("tcp.close", payload)?
		Ok({})
	}

	## =====================================================================
	## Domain 6: Read-Only Environment
	## =====================================================================

	decode_env_get : Str -> Try([Some(Str), None], Error)
	decode_env_get = |raw| {
		v = decode_envelope(raw)?
		found = j_bool(v, "found")?
		if !found {
			return Ok(None)
		}
		j_opt_str(v, "value")
	}

	decode_env_list : Str -> Try(List(EnvEntry), Error)
	decode_env_list = |raw| {
		v = decode_envelope(raw)?
		j_headers(v, "entries")
	}

	## Look up a single environment variable by name.
	env_get! : Str => Try([Some(Str), None], Error)
	env_get! = |name| {
		payload = json_obj([json_kv("name", json_escape_str(name))])
		decode_env_get(Host.perform!("env.get", payload))
	}

	## List environment variables matching `prefix` up to `max_entries`.
	env_list! : { prefix : Str, max_entries : U64 } => Try(List(EnvEntry), Error)
	env_list! = |args| {
		payload = json_obj([
			json_kv("prefix", json_escape_str(args.prefix)),
			json_kv("max_entries", args.max_entries.to_str()),
		])
		decode_env_list(Host.perform!("env.list", payload))
	}

	## =====================================================================
	## Domain 7: Paths
	## =====================================================================

	decode_resolved_path : Str -> Try(ResolvedPath, Error)
	decode_resolved_path = |raw| {
		v = decode_envelope(raw)?
		root = j_str(v, "root")?
		relative = j_str(v, "relative")?
		resolved = j_str(v, "resolved")?
		exists = j_bool(v, "exists")?
		Ok({ root, relative, resolved, exists })
	}

	decode_path_info : Str -> Try(PathInfo, Error)
	decode_path_info = |raw| {
		v = decode_envelope(raw)?
		path = j_str(v, "path")?
		normalized = j_str(v, "normalized")?
		dirname = j_str(v, "dirname")?
		basename = j_str(v, "basename")?
		stem = j_str(v, "stem")?
		extension = j_str(v, "extension")?
		is_absolute = j_bool(v, "is_absolute")?
		Ok({ path, normalized, dirname, basename, stem, extension, is_absolute })
	}

	## Query the process current working directory.
	path_cwd! : () => Try(Str, Error)
	path_cwd! = || {
		v = perform_json!("path.cwd", "{}")?
		j_str(v, "path")
	}

	## Query the canonical host temporary directory.
	path_temp_dir! : () => Try(Str, Error)
	path_temp_dir! = || {
		v = perform_json!("path.temp_dir", "{}")?
		j_str(v, "path")
	}

	## Validate and resolve `path` strictly within `root` (rejecting traversal and symlinks).
	path_resolve_rooted! : { root : Str, path : Str } => Try(ResolvedPath, Error)
	path_resolve_rooted! = |args| {
		payload = json_obj([
			json_kv("root", json_escape_str(args.root)),
			json_kv("path", json_escape_str(args.path)),
		])
		decode_resolved_path(Host.perform!("path.resolve_rooted", payload))
	}

	## Join relative `segments` onto `base`, rejecting absolute segments or `..`.
	path_join! : { base : Str, segments : List(Str) } => Try(Str, Error)
	path_join! = |args| {
		payload = json_obj([
			json_kv("base", json_escape_str(args.base)),
			json_kv("segments", json_str_list(args.segments)),
		])
		v = perform_json!("path.join", payload)?
		j_str(v, "path")
	}

	## Inspect a path lexically (normalized, dirname, basename, stem, extension).
	path_inspect! : Str => Try(PathInfo, Error)
	path_inspect! = |path| {
		payload = json_obj([json_kv("path", json_escape_str(path))])
		decode_path_info(Host.perform!("path.inspect", payload))
	}

	## =====================================================================
	## Domain 8: Unix Time & Bounded Sleep
	## =====================================================================

	decode_timestamp : Str -> Try(Timestamp, Error)
	decode_timestamp = |raw| {
		v = decode_envelope(raw)?
		unix_seconds = j_i64(v, "unix_seconds")?
		unix_millis = j_i64(v, "unix_millis")?
		unix_nanos = j_i64(v, "unix_nanos")?
		monotonic_millis = j_i64(v, "monotonic_millis")?
		monotonic_nanos = j_i64(v, "monotonic_nanos")?
		Ok({ unix_seconds, unix_millis, unix_nanos, monotonic_millis, monotonic_nanos })
	}

	## Read current Unix wall-clock and monotonic timestamps.
	time_now! : () => Try(Timestamp, Error)
	time_now! = || decode_timestamp(Host.perform!("time.now", "{}"))

	## Sleep monotonically up to the platform cap (30,000 ms), returning elapsed ms.
	time_sleep! : U64 => Try(U64, Error)
	time_sleep! = |duration_ms| {
		payload = json_obj([json_kv("duration_ms", duration_ms.to_str())])
		v = perform_json!("time.sleep", payload)?
		j_u64(v, "slept_ms")
	}

	## =====================================================================
	## Domain 9: Binary-Safe OsPath, Enriched Metadata, Bounded Path Rules,
	## Independent Stdout/Stderr, and Streaming Outgoing HTTP(S) Download
	## =====================================================================

	u16_at : List(U16), U64 -> U16
	u16_at = |units, idx| match units.get(idx) {
		Ok(u) => u
		Err(_) => 0.U16
	}

	utf16_to_utf8_strict : List(U16) -> Try(Str, Error)
	utf16_to_utf8_strict = |units| {
		n = List.len(units)
		var $out = List.with_capacity(n)
		var $i = 0.U64
		while $i < n {
			c = u16_at(units, $i).to_u64()
			if c >= 0xD800 and c <= 0xDBFF {
				if $i + 1 >= n {
					return Err(Utf8Error("unpaired high UTF-16 surrogate"))
				}
				lo = u16_at(units, $i + 1).to_u64()
				if lo < 0xDC00 or lo > 0xDFFF {
					return Err(Utf8Error("unpaired high UTF-16 surrogate"))
				}
				cp = 0x10000 + ((c - 0xD800) * 1024) + (lo - 0xDC00)
				$out = append_utf8_cp($out, cp)
				$i = $i + 2
			} else if c >= 0xDC00 and c <= 0xDFFF {
				return Err(Utf8Error("unpaired low UTF-16 surrogate"))
			} else {
				$out = append_utf8_cp($out, c)
				$i = $i + 1
			}
		}
		match Str.from_utf8($out) {
			Ok(s) => Ok(s)
			Err(_) => Err(Utf8Error("invalid UTF-8 produced from UTF-16"))
		}
	}

	utf16_to_utf8_lossy : List(U16) -> Str
	utf16_to_utf8_lossy = |units| {
		n = List.len(units)
		var $out = List.with_capacity(n)
		var $i = 0.U64
		while $i < n {
			c = u16_at(units, $i).to_u64()
			if c >= 0xD800 and c <= 0xDBFF {
				if $i + 1 < n {
					lo = u16_at(units, $i + 1).to_u64()
					if lo >= 0xDC00 and lo <= 0xDFFF {
						cp = 0x10000 + ((c - 0xD800) * 1024) + (lo - 0xDC00)
						$out = append_utf8_cp($out, cp)
						$i = $i + 2
					} else {
						$out = append_utf8_cp($out, 0xFFFD)
						$i = $i + 1
					}
				} else {
					$out = append_utf8_cp($out, 0xFFFD)
					$i = $i + 1
				}
			} else if c >= 0xDC00 and c <= 0xDFFF {
				$out = append_utf8_cp($out, 0xFFFD)
				$i = $i + 1
			} else {
				$out = append_utf8_cp($out, c)
				$i = $i + 1
			}
		}
		Str.from_utf8_lossy($out)
	}

	utf8_to_utf16 : List(U8) -> List(U16)
	utf8_to_utf16 = |bytes| {
		n = List.len(bytes)
		var $out = List.with_capacity(n)
		var $i = 0.U64
		while $i < n {
			b0 = byte_at(bytes, $i).to_u64()
			if b0 < 0x80 {
				$out = $out.append(b0.to_u16_wrap())
				$i = $i + 1
			} else if b0 < 0xE0 and $i + 1 < n {
				b1 = byte_at(bytes, $i + 1).to_u64()
				cp = ((b0 % 32) * 64) + (b1 % 64)
				$out = $out.append(cp.to_u16_wrap())
				$i = $i + 2
			} else if b0 < 0xF0 and $i + 2 < n {
				b1 = byte_at(bytes, $i + 1).to_u64()
				b2 = byte_at(bytes, $i + 2).to_u64()
				cp = ((b0 % 16) * 4096) + ((b1 % 64) * 64) + (b2 % 64)
				$out = $out.append(cp.to_u16_wrap())
				$i = $i + 3
			} else if $i + 3 < n {
				b1 = byte_at(bytes, $i + 1).to_u64()
				b2 = byte_at(bytes, $i + 2).to_u64()
				b3 = byte_at(bytes, $i + 3).to_u64()
				cp = ((b0 % 8) * 262144) + ((b1 % 64) * 4096) + ((b2 % 64) * 64) + (b3 % 64)
				u = cp - 0x10000
				hi = 0xD800 + (u // 1024)
				lo = 0xDC00 + (u % 1024)
				$out = $out.append(hi.to_u16_wrap()).append(lo.to_u16_wrap())
				$i = $i + 4
			} else {
				$out = $out.append(0xFFFD.U16)
				$i = $i + 1
			}
		}
		$out
	}

	## Construct an `OsPath` from valid UTF-8 text.
	os_path_utf8 : Str -> OsPath
	os_path_utf8 = |s| Utf8(s)

	## Construct a Unix `OsPath` from raw bytes. Valid UTF-8 is canonicalized to `Utf8`;
	## non-UTF-8 byte sequences are preserved losslessly as `UnixBytes`.
	os_path_unix_bytes : List(U8) -> OsPath
	os_path_unix_bytes = |bytes| match Str.from_utf8(bytes) {
		Ok(s) => Utf8(s)
		Err(_) => UnixBytes(bytes)
	}

	## Construct a Windows `OsPath` from raw UTF-16 code units. Valid UTF-16 is
	## canonicalized to `Utf8`; unpaired surrogates are preserved as `WindowsU16s`.
	os_path_windows_u16s : List(U16) -> OsPath
	os_path_windows_u16s = |units| match utf16_to_utf8_strict(units) {
		Ok(s) => Utf8(s)
		Err(_) => WindowsU16s(units)
	}

	## Convert an `OsPath` to `Str` only if it is valid Unicode.
	os_path_to_str_try : OsPath -> Try(Str, Error)
	os_path_to_str_try = |p| match p {
		Utf8(s) => Ok(s)
		UnixBytes(bs) => match Str.from_utf8(bs) {
			Ok(s) => Ok(s)
			Err(_) => Err(Utf8Error("Unix path bytes are not valid UTF-8"))
		}
		WindowsU16s(ws) => utf16_to_utf8_strict(ws)
	}

	## Convert an `OsPath` to a human-readable display string, replacing invalid bytes
	## or unpaired UTF-16 surrogates with U+FFFD. Never use for lossless roundtripping.
	os_path_display : OsPath -> Str
	os_path_display = |p| match p {
		Utf8(s) => s
		UnixBytes(bs) => Str.from_utf8_lossy(bs)
		WindowsU16s(ws) => utf16_to_utf8_lossy(ws)
	}

	## Join a UTF-8 child segment onto any `OsPath` without losing raw bytes or surrogates.
	os_path_join_utf8 : OsPath, Str -> OsPath
	os_path_join_utf8 = |base, segment| {
		if Str.is_empty(segment) {
			return base
		}
		match base {
			Utf8(s) => {
				if Str.is_empty(s) {
					Utf8(segment)
				} else if Str.ends_with(s, "/") {
					Utf8("${s}${segment}")
				} else {
					Utf8("${s}/${segment}")
				}
			}
			UnixBytes(bs) => {
				seg_bs = Str.to_utf8(segment)
				if List.len(bs) == 0 {
					os_path_unix_bytes(seg_bs)
				} else {
					last = byte_at(bs, List.len(bs) - 1)
					var $out = if last == '/' {
						bs
					} else {
						bs.append('/')
					}
					for b in seg_bs {
						$out = $out.append(b)
					}
					os_path_unix_bytes($out)
				}
			}
			WindowsU16s(ws) => {
				seg_ws = utf8_to_utf16(Str.to_utf8(segment))
				if List.len(ws) == 0 {
					os_path_windows_u16s(seg_ws)
				} else {
					last = u16_at(ws, List.len(ws) - 1)
					var $out = if last == 47 or last == 92 {
						ws
					} else {
						ws.append(92)
					}
					for w in seg_ws {
						$out = $out.append(w)
					}
					os_path_windows_u16s($out)
				}
			}
		}
	}

	## Join raw Unix bytes onto a `Utf8` or `UnixBytes` `OsPath`, preserving non-UTF-8 bytes.
	os_path_join_bytes : OsPath, List(U8) -> Try(OsPath, Error)
	os_path_join_bytes = |base, segment| {
		for b in segment {
			if b == 0 {
				return Err(InvalidArgument("Unix path bytes must not contain NUL"))
			}
		}
		match base {
			WindowsU16s(_) => Err(InvalidArgument("cannot join raw Unix bytes onto WindowsU16s OsPath"))
			Utf8(s) => {
				bs = Str.to_utf8(s)
				if List.len(bs) == 0 {
					Ok(os_path_unix_bytes(segment))
				} else if List.len(segment) == 0 {
					Ok(Utf8(s))
				} else {
					last = byte_at(bs, List.len(bs) - 1)
					var $out = if last == '/' {
						bs
					} else {
						bs.append('/')
					}
					for b in segment {
						$out = $out.append(b)
					}
					Ok(os_path_unix_bytes($out))
				}
			}
			UnixBytes(bs) => {
				if List.len(bs) == 0 {
					Ok(os_path_unix_bytes(segment))
				} else if List.len(segment) == 0 {
					Ok(UnixBytes(bs))
				} else {
					last = byte_at(bs, List.len(bs) - 1)
					var $out = if last == '/' {
						bs
					} else {
						bs.append('/')
					}
					for b in segment {
						$out = $out.append(b)
					}
					Ok(os_path_unix_bytes($out))
				}
			}
		}
	}

	## Extract the final filename component of an `OsPath` losslessly.
	os_path_filename : OsPath -> [Some(OsPath), None]
	os_path_filename = |p| match p {
		Utf8(s) => {
			bs = Str.to_utf8(s)
			match os_path_filename(UnixBytes(bs)) {
				Some(f) => Some(f)
				None => None
			}
		}
		UnixBytes(bs) => {
			var $end = List.len(bs)
			while $end > 0 and byte_at(bs, $end - 1) == '/' {
				$end = $end - 1
			}
			if $end == 0 {
				return None
			}
			var $start = $end
			while $start > 0 and byte_at(bs, $start - 1) != '/' {
				$start = $start - 1
			}
			leaf = List.sublist(bs, { start: $start, len: $end - $start })
			if leaf == ['.'] or leaf == ['.', '.'] {
				None
			} else {
				Some(os_path_unix_bytes(leaf))
			}
		}
		WindowsU16s(ws) => {
			var $end = List.len(ws)
			while $end > 0 and (u16_at(ws, $end - 1) == 47 or u16_at(ws, $end - 1) == 92) {
				$end = $end - 1
			}
			if $end == 0 {
				return None
			}
			var $start = $end
			while $start > 0 and u16_at(ws, $start - 1) != 47 and u16_at(ws, $start - 1) != 92 {
				$start = $start - 1
			}
			leaf = List.sublist(ws, { start: $start, len: $end - $start })
			if leaf == [46] or leaf == [46, 46] {
				None
			} else {
				Some(os_path_windows_u16s(leaf))
			}
		}
	}

	## Extract the extension (without leading dot) of an `OsPath`, ignoring leading dotfiles.
	os_path_ext : OsPath -> [Some(OsPath), None]
	os_path_ext = |p| match os_path_filename(p) {
		None => None
		Some(leaf) => match leaf {
			Utf8(s) => {
				bs = Str.to_utf8(s)
				n = List.len(bs)
				var $i = n
				while $i > 1 {
					$i = $i - 1
					if byte_at(bs, $i) == '.' {
						if $i + 1 < n {
							return Some(os_path_unix_bytes(List.sublist(bs, { start: $i + 1, len: n - $i - 1 })))
						}
						return None
					}
				}
				None
			}
			UnixBytes(bs) => {
				n = List.len(bs)
				var $i = n
				while $i > 1 {
					$i = $i - 1
					if byte_at(bs, $i) == '.' {
						if $i + 1 < n {
							return Some(os_path_unix_bytes(List.sublist(bs, { start: $i + 1, len: n - $i - 1 })))
						}
						return None
					}
				}
				None
			}
			WindowsU16s(ws) => {
				n = List.len(ws)
				var $i = n
				while $i > 1 {
					$i = $i - 1
					if u16_at(ws, $i) == 46 {
						if $i + 1 < n {
							return Some(os_path_windows_u16s(List.sublist(ws, { start: $i + 1, len: n - $i - 1 })))
						}
						return None
					}
				}
				None
			}
		}
	}

	## Encode an `OsPath` into the host JSON wire representation.
	json_os_path : OsPath -> Str
	json_os_path = |p| match p {
		Utf8(s) => json_obj([
			json_kv("encoding", json_escape_str("utf8")),
			json_kv("utf8", json_escape_str(s)),
		])
		UnixBytes(bs) => json_obj([
			json_kv("encoding", json_escape_str("unix_bytes")),
			json_kv("bytes_base64", json_escape_str(base64_encode(bs))),
		])
		WindowsU16s(ws) => json_obj([
			json_kv("encoding", json_escape_str("windows_u16s")),
			json_kv("u16s", json_arr(ws.map(|u| u.to_str()))),
		])
	}

	decode_os_path_val : JsonValue -> Try(OsPath, Error)
	decode_os_path_val = |v| {
		enc = j_str(v, "encoding")?
		match enc {
			"utf8" => Ok(Utf8(j_str(v, "utf8")?))
			"unix_bytes" => {
				b64 = j_str(v, "bytes_base64")?
				bs = base64_decode(b64)?
				Ok(os_path_unix_bytes(bs))
			}
			"windows_u16s" => {
				arr = j_arr(v, "u16s")?
				var $units = List.with_capacity(List.len(arr))
				for item in arr {
					match item {
						JInt(iv) => {
							u = iv.to_u16_try() ? |_| HostDecodeError("windows_u16s element out of U16 range")
							$units = $units.append(u)
						}
						_ => {
							return Err(HostDecodeError("windows_u16s element is not an integer"))
						}
					}
				}
				Ok(os_path_windows_u16s($units))
			}
			_ => Err(HostDecodeError("unknown OsPath encoding '${enc}'"))
		}
	}

	j_os_path : JsonValue, Str -> Try(OsPath, Error)
	j_os_path = |obj, key| {
		v = jobj_find(obj, key)?
		decode_os_path_val(v)
	}

	## Decode enriched metadata returned by `fs.stat`.
	decode_file_metadata : Str -> Try(FileMetadata, Error)
	decode_file_metadata = |raw| {
		v = decode_envelope(raw)?
		exists = j_bool(v, "exists")?
		kind_s = j_str(v, "kind")?
		size = j_u64(v, "size")?
		mtime_ms = j_i64(v, "mtime_ms")?
		atime_ms = j_i64(v, "atime_ms")?
		has_created = j_bool(v, "has_created_time")?
		raw_created = j_i64(v, "created_ms")?
		created_ms = if has_created {
			Some(raw_created)
		} else {
			None
		}
		readable = j_bool(v, "readable")?
		writable = j_bool(v, "writable")?
		executable = j_bool(v, "executable")?
		os_path = j_os_path(v, "os_path")?
		Ok({
			exists,
			kind: parse_file_kind(kind_s),
			size,
			mtime_ms,
			atime_ms,
			created_ms,
			readable,
			writable,
			executable,
			os_path,
		})
	}

	## Decode lossless directory entries returned by `fs.list`.
	decode_os_dir_entries : Str -> Try(List(OsDirEntry), Error)
	decode_os_dir_entries = |raw| {
		v = decode_envelope(raw)?
		items = j_arr(v, "entries")?
		var $out = List.with_capacity(List.len(items))
		for item in items {
			name = j_str(item, "name")?
			os_name = j_os_path(item, "os_name")?
			kind_s = j_str(item, "kind")?
			size = j_u64(item, "size")?
			mtime_ms = j_i64(item, "mtime_ms")?
			atime_ms = j_i64(item, "atime_ms")?
			has_created = j_bool(item, "has_created_time")?
			raw_created = j_i64(item, "created_ms")?
			created_ms = if has_created {
				Some(raw_created)
			} else {
				None
			}
			readable = j_bool(item, "readable")?
			writable = j_bool(item, "writable")?
			executable = j_bool(item, "executable")?
			$out = $out.append({
				name,
				os_name,
				kind: parse_file_kind(kind_s),
				size,
				mtime_ms,
				atime_ms,
				created_ms,
				readable,
				writable,
				executable,
			})
		}
		Ok($out)
	}

	decode_os_file_read_bytes : Str -> Try(OsFileReadBytes, Error)
	decode_os_file_read_bytes = |raw| {
		v = decode_envelope(raw)?
		path = j_str(v, "path")?
		os_path = j_os_path(v, "os_path")?
		b64 = j_str(v, "content_base64")?
		content = base64_decode(b64)?
		bytes = j_u64(v, "bytes")?
		mtime_ms = j_i64(v, "mtime_ms")?
		Ok({ path, os_path, content, bytes, mtime_ms })
	}

	decode_os_file_write : Str -> Try(OsFileWriteResult, Error)
	decode_os_file_write = |raw| {
		v = decode_envelope(raw)?
		path = j_str(v, "path")?
		os_path = j_os_path(v, "os_path")?
		bytes = j_u64(v, "bytes")?
		Ok({ path, os_path, bytes })
	}

	## Inspect full rooted metadata (kind, size, permissions, mtime, atime, created_ms)
	## using binary-safe `OsPath` inputs without following symlinks.
	fs_metadata! : { root : OsPath, path : OsPath } => Try(FileMetadata, Error)
	fs_metadata! = |args| {
		payload = json_obj([
			json_kv("root", json_os_path(args.root)),
			json_kv("path", json_os_path(args.path)),
		])
		decode_file_metadata(Host.perform!("fs.stat", payload))
	}

	## List rooted directory entries preserving lossless `os_name` and full metadata.
	fs_list_os! : { root : OsPath, path : OsPath, max_entries : U64 } => Try(List(OsDirEntry), Error)
	fs_list_os! = |args| {
		payload = json_obj([
			json_kv("root", json_os_path(args.root)),
			json_kv("path", json_os_path(args.path)),
			json_kv("max_entries", args.max_entries.to_str()),
		])
		decode_os_dir_entries(Host.perform!("fs.list", payload))
	}

	## Read raw file bytes through a binary-safe rooted `OsPath`.
	fs_read_os_bytes! : { root : OsPath, path : OsPath, max_bytes : U64 } => Try(OsFileReadBytes, Error)
	fs_read_os_bytes! = |args| {
		payload = json_obj([
			json_kv("root", json_os_path(args.root)),
			json_kv("path", json_os_path(args.path)),
			json_kv("max_bytes", args.max_bytes.to_str()),
			json_kv("encoding", json_escape_str("base64")),
		])
		decode_os_file_read_bytes(Host.perform!("fs.read", payload))
	}

	## Atomically write raw file bytes through a binary-safe rooted `OsPath`.
	fs_write_os_bytes! : {
		root : OsPath,
		path : OsPath,
		content : List(U8),
		max_bytes : U64,
		create_dirs : Bool,
		overwrite : Bool,
		sync : Bool,
	} => Try(OsFileWriteResult, Error)
	fs_write_os_bytes! = |args| {
		payload = json_obj([
			json_kv("root", json_os_path(args.root)),
			json_kv("path", json_os_path(args.path)),
			json_kv("content_base64", json_escape_str(base64_encode(args.content))),
			json_kv("max_bytes", args.max_bytes.to_str()),
			json_kv("create_dirs", json_bool(args.create_dirs)),
			json_kv("overwrite", json_bool(args.overwrite)),
			json_kv("sync", json_bool(args.sync)),
		])
		decode_os_file_write(Host.perform!("fs.write", payload))
	}

	## Delete a regular file (or empty dir when `remove_empty_dir` is True) via binary-safe `OsPath`.
	fs_delete_os! : { root : OsPath, path : OsPath, remove_empty_dir : Bool } => Try({}, Error)
	fs_delete_os! = |args| {
		payload = json_obj([
			json_kv("root", json_os_path(args.root)),
			json_kv("path", json_os_path(args.path)),
			json_kv("remove_empty_dir", json_bool(args.remove_empty_dir)),
		])
		_ = perform_json!("fs.delete", payload)?
		Ok({})
	}

	## Query the process current working directory as a binary-safe `OsPath`.
	os_path_cwd! : () => Try(OsPath, Error)
	os_path_cwd! = || {
		v = perform_json!("path.cwd", "{}")?
		j_os_path(v, "os_path")
	}

	## Query the canonical host temporary directory as a binary-safe `OsPath`.
	os_path_temp_dir! : () => Try(OsPath, Error)
	os_path_temp_dir! = || {
		v = perform_json!("path.temp_dir", "{}")?
		j_os_path(v, "os_path")
	}

	## =====================================================================
	## Bounded Cross-Platform Name & Relative Path Validators
	## =====================================================================

	ascii_upper_byte : U8 -> U8
	ascii_upper_byte = |b| if b >= 'a' and b <= 'z' {
		b - 32
	} else {
		b
	}

	is_windows_reserved_stem : List(U8) -> Bool
	is_windows_reserved_stem = |bytes| {
		var $stem_len = List.len(bytes)
		var $k = 0.U64
		while $k < List.len(bytes) {
			if byte_at(bytes, $k) == '.' {
				$stem_len = $k
				break
			}
			$k = $k + 1
		}
		if $stem_len < 3 or $stem_len > 4 {
			return False
		}
		b0 = ascii_upper_byte(byte_at(bytes, 0))
		b1 = ascii_upper_byte(byte_at(bytes, 1))
		b2 = ascii_upper_byte(byte_at(bytes, 2))
		if $stem_len == 3 {
			(b0 == 'C' and b1 == 'O' and b2 == 'N')
				or (b0 == 'P' and b1 == 'R' and b2 == 'N')
				or (b0 == 'A' and b1 == 'U' and b2 == 'X')
				or (b0 == 'N' and b1 == 'U' and b2 == 'L')
		} else {
			b3 = byte_at(bytes, 3)
			is_1_to_9 = b3 >= '1' and b3 <= '9'
			is_1_to_9
				and ((b0 == 'C' and b1 == 'O' and b2 == 'M') or (b0 == 'L' and b1 == 'P' and b2 == 'T'))
		}
	}

	## Validate a single bounded cross-platform filename/segment (at most `max_bytes`,
	## capped at 255 bytes). Rejects empty names, `.`/`..`, dotfiles, slashes,
	## backslashes, colons, control chars, trailing dots/spaces, and Windows
	## reserved device names (`CON`, `NUL`, `COM1`, etc.).
	validate_bounded_name : Str, U64 -> Try(Str, Error)
	validate_bounded_name = |name, max_bytes| {
		if max_bytes == 0 {
			return Err(InvalidArgument("max_bytes must be >= 1"))
		}
		cap = if max_bytes > 255 {
			255
		} else {
			max_bytes
		}
		bytes = Str.to_utf8(name)
		n = List.len(bytes)
		if n == 0 {
			return Err(InvalidArgument("path segment must be non-empty"))
		}
		if n > cap {
			return Err(LimitExceeded("path segment length ${n.to_str()} exceeds limit ${cap.to_str()}"))
		}
		if name == "." or name == ".." {
			return Err(PathEscape("dot traversal segments are forbidden"))
		}
		first = byte_at(bytes, 0)
		last = byte_at(bytes, n - 1)
		if first == '.' {
			return Err(InvalidArgument("hidden dotfiles starting with '.' are rejected"))
		}
		if last == ' ' or last == '.' {
			return Err(InvalidArgument("path segment must not end with space or '.'"))
		}
		for b in bytes {
			if b == '/' or b == '\\' or b == ':' {
				return Err(PathEscape("path separators and drive colons are forbidden in segment"))
			}
			if b < 0x20 or b == 0x7F or b == '<' or b == '>' or b == '"' or b == '|' or b == '?' or b == '*' {
				return Err(InvalidArgument("illegal character in bounded path segment"))
			}
		}
		if is_windows_reserved_stem(bytes) {
			return Err(InvalidArgument("Windows reserved device name is forbidden"))
		}
		Ok(name)
	}

	## Validate a bounded cross-platform relative child path (e.g. `max_bytes = 4096`).
	## Enforces non-empty `/`-separated segments with zero empty components, no `.`/`..`,
	## no dotfiles, no backslashes or drive colons, and cross-platform segment safety.
	validate_bounded_relative_path : Str, U64 -> Try(Str, Error)
	validate_bounded_relative_path = |relative, max_bytes| {
		if max_bytes == 0 {
			return Err(InvalidArgument("max_bytes must be >= 1"))
		}
		bytes = Str.to_utf8(relative)
		n = List.len(bytes)
		if n == 0 {
			return Err(InvalidArgument("relative path must be non-empty"))
		}
		if n > max_bytes {
			return Err(LimitExceeded("relative path length ${n.to_str()} exceeds limit ${max_bytes.to_str()}"))
		}
		first = byte_at(bytes, 0)
		if first == '/' or first == '\\' {
			return Err(PathEscape("relative path must not be absolute"))
		}
		for b in bytes {
			if b == '\\' or b == ':' {
				return Err(PathEscape("backslashes and colons are forbidden in relative paths"))
			}
			if b == 0 {
				return Err(InvalidArgument("NUL bytes are forbidden in relative paths"))
			}
		}
		segments = Str.split_on(relative, "/")
		for seg in segments {
			_ = validate_bounded_name(seg, 255)?
		}
		Ok(relative)
	}

	## =====================================================================
	## Independent Binary-Safe Stdout & Stderr Writes
	## =====================================================================

	## Write UTF-8 text directly to `stdout` (without trailing newline).
	stdout_write! : Str => Try(U64, Error)
	stdout_write! = |text| {
		payload = json_obj([
			json_kv("content", json_escape_str(text)),
			json_kv("append_newline", json_bool(False)),
		])
		v = perform_json!("stdout.write", payload)?
		j_u64(v, "bytes")
	}

	## Atomically write a UTF-8 line with trailing `\n` to `stdout`.
	stdout_line! : Str => Try(U64, Error)
	stdout_line! = |text| {
		payload = json_obj([
			json_kv("content", json_escape_str(text)),
			json_kv("append_newline", json_bool(True)),
		])
		v = perform_json!("stdout.write", payload)?
		j_u64(v, "bytes")
	}

	## Write arbitrary raw bytes (including NUL and non-UTF-8) directly to `stdout`.
	stdout_write_bytes! : List(U8) => Try(U64, Error)
	stdout_write_bytes! = |bytes| {
		payload = json_obj([
			json_kv("content_base64", json_escape_str(base64_encode(bytes))),
			json_kv("append_newline", json_bool(False)),
		])
		v = perform_json!("stdout.write", payload)?
		j_u64(v, "bytes")
	}

	## Write UTF-8 text directly to `stderr` (independent lock from `stdout`).
	stderr_write! : Str => Try(U64, Error)
	stderr_write! = |text| {
		payload = json_obj([
			json_kv("content", json_escape_str(text)),
			json_kv("append_newline", json_bool(False)),
		])
		v = perform_json!("stderr.write", payload)?
		j_u64(v, "bytes")
	}

	## Atomically write a UTF-8 line with trailing `\n` to `stderr`.
	stderr_line! : Str => Try(U64, Error)
	stderr_line! = |text| {
		payload = json_obj([
			json_kv("content", json_escape_str(text)),
			json_kv("append_newline", json_bool(True)),
		])
		v = perform_json!("stderr.write", payload)?
		j_u64(v, "bytes")
	}

	## Write arbitrary raw bytes (including NUL and non-UTF-8) directly to `stderr`.
	stderr_write_bytes! : List(U8) => Try(U64, Error)
	stderr_write_bytes! = |bytes| {
		payload = json_obj([
			json_kv("content_base64", json_escape_str(base64_encode(bytes))),
			json_kv("append_newline", json_bool(False)),
		])
		v = perform_json!("stderr.write", payload)?
		j_u64(v, "bytes")
	}

	## =====================================================================
	## Streaming Outgoing HTTP(S) Download into a Rooted File
	## =====================================================================

	## Build an `HttpDownloadRequest` with safe defaults (GET, 16 MiB cap,
	## no redirects, no overwrite, `only_on_2xx: True`, `sync: True`).
	http_default_download_request : { url : Str, root : OsPath, path : OsPath } -> HttpDownloadRequest
	http_default_download_request = |args| {
		method: "GET",
		url: args.url,
		headers: [],
		body: NoBody,
		root: args.root,
		path: args.path,
		connect_timeout_ms: 5000,
		timeout_ms: 15000,
		max_bytes: 16777216,
		max_header_bytes: 65536,
		follow_redirects: False,
		max_redirects: 0,
		ca_bundle: None,
		overwrite: False,
		create_dirs: False,
		sync: True,
		only_on_2xx: True,
		expected_sha256: None,
	}

	encode_http_download_request : HttpDownloadRequest -> Str
	encode_http_download_request = |req| {
		var $fields = [
			json_kv("method", json_escape_str(req.method)),
			json_kv("url", json_escape_str(req.url)),
			json_kv("headers", json_headers(req.headers)),
			json_kv("root", json_os_path(req.root)),
			json_kv("path", json_os_path(req.path)),
			json_kv("connect_timeout_ms", req.connect_timeout_ms.to_str()),
			json_kv("timeout_ms", req.timeout_ms.to_str()),
			json_kv("max_bytes", req.max_bytes.to_str()),
			json_kv("max_header_bytes", req.max_header_bytes.to_str()),
			json_kv("follow_redirects", json_bool(req.follow_redirects)),
			json_kv("max_redirects", req.max_redirects.to_str()),
			json_kv("ca_bundle", json_opt_str(req.ca_bundle)),
			json_kv("overwrite", json_bool(req.overwrite)),
			json_kv("create_dirs", json_bool(req.create_dirs)),
			json_kv("sync", json_bool(req.sync)),
			json_kv("only_on_2xx", json_bool(req.only_on_2xx)),
			json_kv("expected_sha256", json_opt_str(req.expected_sha256)),
		]
		match req.body {
			NoBody => {}
			TextBody(t) => {
				$fields = $fields.append(json_kv("body", json_escape_str(t)))
			}
			BytesBody(bs) => {
				$fields = $fields.append(json_kv("body_base64", json_escape_str(base64_encode(bs))))
			}
		}
		json_obj($fields)
	}

	decode_http_download_response : Str -> Try(HttpDownloadResponse, Error)
	decode_http_download_response = |raw| {
		v = decode_envelope(raw)?
		status = j_u16(v, "status")?
		effective_url = j_str(v, "effective_url")?
		headers = j_headers(v, "headers")?
		path = j_str(v, "path")?
		os_path = j_os_path(v, "os_path")?
		bytes = j_u64(v, "bytes")?
		sha256 = j_str(v, "sha256")?
		redirects = j_u64(v, "redirects")?
		duration_ms = j_u64(v, "duration_ms")?
		Ok({ status, effective_url, headers, path, os_path, bytes, sha256, redirects, duration_ms })
	}

	## Stream an outgoing HTTP(S) response body directly into a private temporary
	## sibling inside `root`/`path`, enforcing `max_bytes`, deadlines, `only_on_2xx`,
	## and optional `expected_sha256` before atomic commit.
	http_download! : HttpDownloadRequest => Try(HttpDownloadResponse, Error)
	http_download! = |req| decode_http_download_response(Host.perform!("http.download", encode_http_download_request(req)))
}

# Pure codec, Base64, JSON, OsPath, bounded-path, error-typing, and decoder unit tests.

expect Effects.base64_encode([]) == ""
expect Effects.base64_encode(Str.to_utf8("f")) == "Zg=="
expect Effects.base64_encode(Str.to_utf8("fo")) == "Zm8="
expect Effects.base64_encode(Str.to_utf8("foo")) == "Zm9v"
expect Effects.base64_encode(Str.to_utf8("foobar")) == "Zm9vYmFy"
expect Effects.base64_encode([0, 1, 2, 254, 255]) == "AAEC/v8="

expect Effects.base64_decode("") == Ok([])
expect Effects.base64_decode("Zg==") == Ok(Str.to_utf8("f"))
expect Effects.base64_decode("Zm8=") == Ok(Str.to_utf8("fo"))
expect Effects.base64_decode("Zm9v") == Ok(Str.to_utf8("foo"))
expect Effects.base64_decode("AAEC/v8=") == Ok([0, 1, 2, 254, 255])
expect match Effects.base64_decode("abc") {
	Err(HostDecodeError(_)) => True
	_ => False
}
expect match Effects.base64_decode("Zh==") {
	Err(HostDecodeError(_)) => True
	_ => False
}

expect Effects.json_escape_str("hello \"world\"\n\t\\") == "\"hello \\\"world\\\"\\n\\t\\\\\""

expect match Effects.json_parse("{\"a\":1,\"b\":[true,false,null,\"hi\\u0021\\uD83D\\uDE00\"]}") {
	Ok(_) => True
	Err(_) => False
}
expect match Effects.json_parse("{\"unterminated") {
	Err(HostDecodeError(_)) => True
	_ => False
}

expect Effects.parse_error("timeout: exceeded 500ms") == Timeout("exceeded 500ms")
expect Effects.parse_error("limit_exceeded: too big") == LimitExceeded("too big")
expect Effects.parse_error("path_escape: symlink rejected") == PathEscape("symlink rejected")
expect Effects.parse_error("tls_error: bad cert") == TlsError("bad cert")
expect Effects.parse_error("unknown: msg") == Other("unknown: msg")

expect match Effects.decode_envelope("{\"error\":\"path_escape: blocked\"}") {
	Err(PathEscape("blocked")) => True
	_ => False
}

expect match Effects.decode_http_response("{\"ok\":{\"status\":200,\"effective_url\":\"http://127.0.0.1/\",\"headers\":[{\"name\":\"x-a\",\"value\":\"1\"}],\"body\":\"ok\",\"body_base64\":null,\"bytes\":2,\"redirects\":0,\"duration_ms\":5}}") {
	Ok(r) => r.status == 200 and r.body == "ok" and r.bytes == 2 and List.len(r.headers) == 1
	Err(_) => False
}

expect match Effects.decode_http_bytes_response("{\"ok\":{\"status\":200,\"effective_url\":\"http://127.0.0.1/bin\",\"headers\":[],\"body\":\"\",\"body_base64\":\"AAEC/v8=\",\"bytes\":5,\"redirects\":0,\"duration_ms\":1}}") {
	Ok(r) => r.status == 200 and r.body == [0, 1, 2, 254, 255]
	Err(_) => False
}

expect match Effects.decode_range_download("{\"ok\":{\"status\":206,\"start\":0,\"end\":3,\"bytes\":4,\"content_length\":4,\"total_size\":10,\"content_range\":\"bytes 0-3/10\",\"accept_ranges\":\"bytes\",\"etag\":\"\\\"10-1-0\\\"\",\"mtime_ms\":1000,\"content_type\":\"application/octet-stream\",\"content_disposition\":\"attachment; filename=\\\"a.bin\\\"\",\"body_base64\":\"QUJDRA==\"}}") {
	Ok(dl) => {
		msg = Effects.range_download_message(dl)
		dl.status == 206 and msg.body == Str.to_utf8("ABCD") and List.len(msg.headers) == 5
	}
	Err(_) => False
}

expect match Effects.decode_multipart_form("{\"ok\":{\"boundary\":\"abc\",\"parts\":[{\"name\":\"field\",\"filename\":null,\"content_type\":\"text/plain\",\"headers\":[],\"bytes\":3,\"text\":\"hey\",\"data_base64\":\"aGV5\"}]}}") {
	Ok(form) => form.boundary == "abc" and List.len(form.parts) == 1
	Err(_) => False
}

expect match Effects.decode_timestamp("{\"ok\":{\"unix_seconds\":1700000000,\"unix_millis\":1700000000123,\"unix_nanos\":1700000000123456789,\"monotonic_millis\":42,\"monotonic_nanos\":42000000}}") {
	Ok(ts) => ts.unix_seconds == 1700000000 and ts.monotonic_millis == 42
	Err(_) => False
}

# Binary-safe OsPath canonicalization, non-UTF-8 Unix bytes, unpaired Windows UTF-16,
# lossy display, join, filename/ext, bounded validators, and new decoders.

expect Effects.os_path_unix_bytes(Str.to_utf8("hello/world.txt")) == Utf8("hello/world.txt")
expect Effects.os_path_unix_bytes([114, 97, 119, 95, 255, 254, 46, 98, 105, 110]) == UnixBytes([114, 97, 119, 95, 255, 254, 46, 98, 105, 110])
expect Effects.os_path_windows_u16s([65, 0xD83D, 0xDE00, 66]) == Utf8("A😀B")
expect Effects.os_path_windows_u16s([65, 0xD800, 66]) == WindowsU16s([65, 0xD800, 66])
expect Effects.os_path_to_str_try(Effects.os_path_utf8("ok.txt")) == Ok("ok.txt")
expect match Effects.os_path_to_str_try(Effects.os_path_unix_bytes([0xFF, 0xFE])) {
	Err(Utf8Error(_)) => True
	_ => False
}
expect match Effects.os_path_to_str_try(Effects.os_path_windows_u16s([0xD800])) {
	Err(Utf8Error(_)) => True
	_ => False
}
expect Effects.os_path_display(Effects.os_path_windows_u16s([65, 0xD800, 66])) == "A\u(FFFD)B"
expect Effects.os_path_display(Effects.os_path_unix_bytes([65, 0xFF, 66])) == "A\u(FFFD)B"

expect Effects.os_path_join_bytes(Effects.os_path_utf8("dir"), [0xFF, 0x41]) == Ok(UnixBytes([100, 105, 114, 47, 0xFF, 0x41]))
expect Effects.os_path_filename(Effects.os_path_unix_bytes([100, 105, 114, 47, 0xFF, 46, 98, 105, 110])) == Some(UnixBytes([0xFF, 46, 98, 105, 110]))
expect Effects.os_path_ext(Effects.os_path_unix_bytes([100, 105, 114, 47, 0xFF, 46, 98, 105, 110])) == Some(Utf8("bin"))
expect Effects.os_path_ext(Effects.os_path_utf8(".bashrc")) == None
expect Effects.os_path_filename(Effects.os_path_windows_u16s([99, 58, 92, 0xD800, 46, 116, 120, 116])) == Some(WindowsU16s([0xD800, 46, 116, 120, 116]))
expect Effects.os_path_ext(Effects.os_path_windows_u16s([99, 58, 92, 0xD800, 46, 116, 120, 116])) == Some(Utf8("txt"))

expect Effects.validate_bounded_name("report-2026_v1.pdf", 64) == Ok("report-2026_v1.pdf")
expect match Effects.validate_bounded_name(".env", 64) {
	Err(InvalidArgument(_)) => True
	_ => False
}
expect match Effects.validate_bounded_name("..", 64) {
	Err(PathEscape(_)) => True
	_ => False
}
expect match Effects.validate_bounded_name("CON.txt", 64) {
	Err(InvalidArgument(_)) => True
	_ => False
}
expect match Effects.validate_bounded_name("too-long-name", 5) {
	Err(LimitExceeded(_)) => True
	_ => False
}

expect Effects.validate_bounded_relative_path("uploads/2026/photo.png", 4096) == Ok("uploads/2026/photo.png")
expect match Effects.validate_bounded_relative_path("/etc/passwd", 4096) {
	Err(PathEscape(_)) => True
	_ => False
}
expect match Effects.validate_bounded_relative_path("a/../b", 4096) {
	Err(PathEscape(_)) => True
	_ => False
}
expect match Effects.validate_bounded_relative_path("a/.hidden/b", 4096) {
	Err(InvalidArgument(_)) => True
	_ => False
}
expect match Effects.validate_bounded_relative_path("a//b", 4096) {
	Err(InvalidArgument(_)) => True
	_ => False
}
expect match Effects.validate_bounded_relative_path("a\\b", 4096) {
	Err(PathEscape(_)) => True
	_ => False
}

expect match Effects.decode_file_metadata("{\"ok\":{\"exists\":true,\"kind\":\"file\",\"size\":12,\"mtime_ms\":1700000000000,\"atime_ms\":1700000000100,\"created_ms\":1700000000000,\"has_created_time\":true,\"readable\":true,\"writable\":true,\"executable\":false,\"os_path\":{\"encoding\":\"unix_bytes\",\"bytes_base64\":\"cmF3X//+\"}}}") {
	Ok(m) => m.exists and m.kind == File and m.size == 12 and m.readable and m.writable and !m.executable and m.created_ms == Some(1700000000000) and m.os_path == UnixBytes([114, 97, 119, 95, 255, 254])
	Err(_) => False
}

expect match Effects.decode_os_dir_entries("{\"ok\":{\"entries\":[{\"name\":\"a.txt\",\"os_name\":{\"encoding\":\"utf8\",\"utf8\":\"a.txt\"},\"kind\":\"file\",\"size\":5,\"mtime_ms\":1,\"atime_ms\":2,\"created_ms\":0,\"has_created_time\":false,\"readable\":true,\"writable\":true,\"executable\":false}]}}") {
	Ok(entries) => match entries {
		[e] => e.name == "a.txt" and e.os_name == Utf8("a.txt") and e.created_ms == None and e.readable
		_ => False
	}
	Err(_) => False
}

expect match Effects.decode_http_download_response("{\"ok\":{\"status\":200,\"effective_url\":\"http://127.0.0.1/f\",\"headers\":[{\"name\":\"content-type\",\"value\":\"application/octet-stream\"}],\"path\":\"sub/f.bin\",\"os_path\":{\"encoding\":\"utf8\",\"utf8\":\"sub/f.bin\"},\"bytes\":4096,\"sha256\":\"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\",\"redirects\":0,\"duration_ms\":7}}") {
	Ok(r) => r.status == 200 and r.bytes == 4096 and r.os_path == Utf8("sub/f.bin") and r.duration_ms == 7
	Err(_) => False
}
