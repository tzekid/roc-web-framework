app [run!] { pf: platform "pf/main.roc" }
import pf.Effects

## End-to-end Roc verification exercising every domain of `platform/Effects.roc`
## against live HTTP, HTTPS/TLS, TCP servers and temporary rooted directories.
run! : () => Str
run! = || {
	match run_checks!() {
		Ok(count) => "PASS: ${count.to_str()} Roc E2E checks passed"
		Err(msg) => "FAIL: ${msg}"
	}
}

assert_ok : Try(a, Effects.Error), Str -> Try(a, Str)
assert_ok = |res, label| match res {
	Ok(v) => Ok(v)
	Err(e) => Err("${label} failed: ${Effects.error_to_str(e)}")
}

assert_true : Bool, Str -> Try({}, Str)
assert_true = |cond, label| if cond {
	Ok({})
} else {
	Err("assertion failed: ${label}")
}

req_env! : Str => Try(Str, Str)
req_env! = |name| {
	v = assert_ok(Effects.env_get!(name), "env_get ${name}")?
	match v {
		Some(s) => Ok(s)
		None => Err("missing env var ${name}")
	}
}

run_checks! : () => Try(U64, Str)
run_checks! = || {
	var $checks = 0.U64

	http_url = req_env!("RF_TEST_HTTP_URL")?
	https_url = req_env!("RF_TEST_HTTPS_URL")?
	ca_bundle = req_env!("RF_TEST_CA_BUNDLE")?
	tcp_port_s = req_env!("RF_TEST_TCP_PORT")?
	workdir = req_env!("RF_TEST_WORKDIR")?
	tcp_port = (U64.from_str(tcp_port_s) ? |_| "bad tcp port").to_u16_try() ? |_| "tcp port out of range"

	# 1. HTTP GET + no default redirects + HTTPS with CA verification
	r1 = assert_ok(Effects.http_get!("${http_url}/hello"), "http_get /hello")?
	assert_true(r1.status == 200 and r1.body == "hello-world" and r1.redirects == 0, "http_get /hello body")?
	$checks = $checks + 1

	r_redir = assert_ok(Effects.http_get!("${http_url}/redirect/2"), "http_get /redirect/2")?
	assert_true(r_redir.status == 302 and r_redir.redirects == 0, "no default redirects")?
	$checks = $checks + 1

	r_follow = assert_ok(
		Effects.http_request!({ ..Effects.http_default_request("GET", "${http_url}/redirect/2"), follow_redirects: True, max_redirects: 3 }),
		"http follow redirects",
	)?
	assert_true(r_follow.status == 200 and r_follow.redirects == 2, "followed 2 redirects")?
	$checks = $checks + 1

	r_bin = assert_ok(
		Effects.http_request_bytes!(Effects.http_default_request("GET", "${http_url}/binary")),
		"http binary bytes",
	)?
	assert_true(r_bin.status == 200 and r_bin.body == [0, 1, 2, 254, 255], "http binary bytes exact")?
	$checks = $checks + 1

	assert_true(
		match Effects.http_request!({ ..Effects.http_default_request("GET", "${http_url}/slow"), timeout_ms: 200 }) {
			Err(Timeout(_)) => True
			_ => False
		},
		"http timeout returns Timeout error",
	)?
	$checks = $checks + 1

	assert_true(
		match Effects.http_request!({ ..Effects.http_default_request("GET", "${http_url}/big"), max_response_bytes: 512 }) {
			Err(LimitExceeded(_)) => True
			_ => False
		},
		"http cap returns LimitExceeded",
	)?
	$checks = $checks + 1

	assert_true(
		match Effects.http_get!("file:///etc/hosts") {
			Err(ProtocolError(_)) => True
			_ => False
		},
		"http blocks file:// scheme",
	)?
	$checks = $checks + 1

	assert_true(
		match Effects.http_get!("${https_url}/hello") {
			Err(TlsError(_)) => True
			_ => False
		},
		"https rejects untrusted self-signed cert",
	)?
	$checks = $checks + 1

	r_tls = assert_ok(
		Effects.http_request!({ ..Effects.http_default_request("GET", "${https_url}/hello"), ca_bundle: Some(ca_bundle) }),
		"https with ca_bundle",
	)?
	assert_true(r_tls.status == 200 and r_tls.body == "hello-world", "https with ca_bundle ok")?
	$checks = $checks + 1

	# 2. Rooted FS + traversal defense + upload staging + RFC 9110 range download
	fs_root = assert_ok(Effects.path_join!({ base: workdir, segments: ["roc_root"] }), "join roc_root")?
	stage_root = assert_ok(Effects.path_join!({ base: workdir, segments: ["roc_stage"] }), "join roc_stage")?
	uploads_root = assert_ok(Effects.path_join!({ base: workdir, segments: ["roc_uploads"] }), "join roc_uploads")?

	_ = assert_ok(
		Effects.fs_write_bytes!({
			root: fs_root,
			path: "dir/bin.dat",
			content: [0, 1, 2, 3, 254, 255],
			max_bytes: 1024,
			create_dirs: True,
			overwrite: True,
			sync: True,
		}),
		"fs_write_bytes",
	)?
	read_bin = assert_ok(Effects.fs_read_bytes!({ root: fs_root, path: "dir/bin.dat", max_bytes: 1024 }), "fs_read_bytes")?
	assert_true(read_bin.content == [0, 1, 2, 3, 254, 255], "fs binary round-trip")?
	$checks = $checks + 1

	assert_true(
		match Effects.fs_read_text!({ root: fs_root, path: "../outside.txt", max_bytes: 1024 }) {
			Err(PathEscape(_)) => True
			_ => False
		},
		"fs_read_text blocks traversal",
	)?
	$checks = $checks + 1

	staged = assert_ok(
		Effects.fs_stage_upload_bytes!({
			staging_root: stage_root,
			content: Str.to_utf8("0123456789ABCDEF"),
			original_filename: "../../invoice (1).txt",
			content_type: "text/plain",
			max_bytes: 4096,
			allowed_extensions: ["txt"],
		}),
		"fs_stage_upload_bytes",
	)?
	assert_true(staged.safe_name == "invoice_1_.txt" and staged.bytes == 16, "staged upload metadata")?
	$checks = $checks + 1

	committed = assert_ok(
		Effects.fs_commit_upload!({
			staging_root: stage_root,
			id: staged.id,
			dest_root: uploads_root,
			dest_path: "users/1/invoice.txt",
			expected_sha256: Some(staged.sha256),
			overwrite: False,
			create_dirs: True,
		}),
		"fs_commit_upload",
	)?
	assert_true(committed.sha256 == staged.sha256 and committed.bytes == 16, "committed upload verified")?
	$checks = $checks + 1

	dl = assert_ok(
		Effects.fs_range_download!({
			..Effects.range_download_default_request(uploads_root, "users/1/invoice.txt"),
			range_header: Some("bytes=10-15"),
			content_type: "text/plain",
			download_name: Some("invoice.txt"),
			max_chunk_bytes: 64,
		}),
		"fs_range_download 206",
	)?
	msg = Effects.range_download_message(dl)
	assert_true(
		msg.status == 206 and msg.body == Str.to_utf8("ABCDEF") and dl.content_range == Some("bytes 10-15/16"),
		"range download 206 message",
	)?
	$checks = $checks + 1

	dl304 = assert_ok(
		Effects.fs_range_download!({
			..Effects.range_download_default_request(uploads_root, "users/1/invoice.txt"),
			if_none_match: Some(dl.etag),
		}),
		"fs_range_download 304",
	)?
	assert_true(dl304.status == 304 and List.len(dl304.body) == 0, "range download 304 If-None-Match")?
	$checks = $checks + 1

	# 3. Multipart binary parsing
	mp_head = Str.to_utf8("--ROCMP\r\nContent-Disposition: form-data; name=\"note\"\r\n\r\nhi\r\n--ROCMP\r\nContent-Disposition: form-data; name=\"bin\"; filename=\"x.bin\"\r\nContent-Type: application/octet-stream\r\n\r\n")
	mp_body = mp_head.concat([0, 9, 255]).concat(Str.to_utf8("\r\n--ROCMP--\r\n"))
	form = assert_ok(
		Effects.multipart_parse!({
			content_type: "multipart/form-data; boundary=ROCMP",
			body: mp_body,
			max_body_bytes: 8192,
			max_parts: 8,
			max_header_bytes: 1024,
			max_part_bytes: 4096,
		}),
		"multipart_parse",
	)?
	assert_true(form.boundary == "ROCMP" and List.len(form.parts) == 2, "multipart 2 parts parsed")?
	p1 = form.parts.get(1) ? |_| "missing part 1"
	assert_true(p1.data == [0, 9, 255] and p1.filename == Some("x.bin"), "multipart binary bytes preserved")?
	$checks = $checks + 1

	# 4. Command execution (argv-only, no shell, timeout)
	cmd_ok = assert_ok(
		Effects.cmd_run!(Effects.cmd_default_request("/bin/echo", ["literal; $(whoami)"])),
		"cmd_run echo",
	)?
	assert_true(cmd_ok.exit_code == 0 and cmd_ok.stdout == "literal; $(whoami)\n", "cmd_run argv literal")?
	$checks = $checks + 1

	assert_true(
		match Effects.cmd_run!({ ..Effects.cmd_default_request("/bin/sh", ["-c", "sleep 5"]), timeout_ms: 150 }) {
			Err(Timeout(_)) => True
			_ => False
		},
		"cmd_run timeout returns Timeout",
	)?
	$checks = $checks + 1

	# 5. TCP exchange + multi-turn handle session
	tcp_ex = assert_ok(
		Effects.tcp_exchange!({ ..Effects.tcp_default_exchange("127.0.0.1", tcp_port), data: TextTcp("ECHO roc\n") }),
		"tcp_exchange",
	)?
	assert_true(tcp_ex.data == "roc\n" and tcp_ex.eof, "tcp_exchange echo")?
	$checks = $checks + 1

	conn = assert_ok(Effects.tcp_connect!({ host: "127.0.0.1", port: tcp_port, connect_timeout_ms: 2000 }), "tcp_connect")?
	_ = assert_ok(Effects.tcp_write_text!({ handle: conn.handle, data: "TWO\n", timeout_ms: 2000, shutdown_write: False }), "tcp_write_text")?
	l1 = assert_ok(Effects.tcp_read_text!({ handle: conn.handle, max_bytes: 64, timeout_ms: 2000, read_until_eof: False, delimiter: Some("\n") }), "tcp_read line 1")?
	l2 = assert_ok(Effects.tcp_read_text!({ handle: conn.handle, max_bytes: 64, timeout_ms: 2000, read_until_eof: False, delimiter: Some("\n") }), "tcp_read line 2")?
	_ = assert_ok(Effects.tcp_close!(conn.handle), "tcp_close")?
	assert_true(l1.data == "LINE1\n" and l2.data == "LINE2\n", "tcp persistent delimited lines")?
	$checks = $checks + 1

	# 6. Env, Paths, Unix Time & Sleep
	env_items = assert_ok(Effects.env_list!({ prefix: "RF_TEST_", max_entries: 64 }), "env_list")?
	assert_true(List.len(env_items) >= 4, "env_list found test vars")?
	$checks = $checks + 1

	cwd = assert_ok(Effects.path_cwd!(), "path_cwd")?
	pinfo = assert_ok(Effects.path_inspect!("/srv//app/index.html"), "path_inspect")?
	resolved = assert_ok(Effects.path_resolve_rooted!({ root: fs_root, path: "dir/bin.dat" }), "path_resolve_rooted")?
	assert_true(Str.starts_with(cwd, "/") and pinfo.extension == "html" and resolved.exists, "path helpers ok")?
	$checks = $checks + 1

	t1 = assert_ok(Effects.time_now!(), "time_now 1")?
	slept = assert_ok(Effects.time_sleep!(20), "time_sleep 20")?
	t2 = assert_ok(Effects.time_now!(), "time_now 2")?
	assert_true(t1.unix_seconds > 1700000000 and slept >= 15 and t2.monotonic_nanos > t1.monotonic_nanos, "time_now + time_sleep monotonic")?
	$checks = $checks + 1

	Ok($checks)
}
