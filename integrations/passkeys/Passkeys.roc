## Optional WebAuthn / passkey authentication package backed by uzyn/passcay.
##
## Kept outside the base host unless an application opts in via its `app` header:
##   app [Context, program] {
##       pf: platform ".../platform/main.roc",
##       passkeys: ".../integrations/passkeys/main.roc",
##   }
##
## Supports two verifier transports against the same Zig/passcay verification core:
##   - `NativeEffect`: in-process host dispatch (`-DRF_ENABLE_PASSKEYS=ON` linking `libpasskeys.a`), or
##   - `HelperBinary(path)`: bounded argv invocation of the compiled `passkeys-verify` Zig binary.
##
## Include `Passkeys.schema` alongside `Session.schema` in `Schema.apply!` during `init!`.
Passkeys := [].{

	## STRICT SQLite schema for single-use WebAuthn challenges and persisted passkey credentials.
	schema : Str
	schema = "CREATE TABLE passkey_challenges(challenge TEXT PRIMARY KEY, kind TEXT NOT NULL, actor TEXT NOT NULL, rp_id TEXT NOT NULL, expires INTEGER NOT NULL) STRICT; CREATE INDEX passkey_challenges_expiry ON passkey_challenges(expires); CREATE TABLE passkey_credentials(credential_id TEXT PRIMARY KEY, actor TEXT NOT NULL, rp_id TEXT NOT NULL, public_key TEXT NOT NULL, algorithm INTEGER NOT NULL, sign_count INTEGER NOT NULL, aaguid TEXT NOT NULL, backup_eligible INTEGER NOT NULL, backup_state INTEGER NOT NULL, created_at INTEGER NOT NULL, last_used_at INTEGER NOT NULL, sign_count_regressions INTEGER NOT NULL) STRICT; CREATE INDEX passkey_credentials_actor_rp ON passkey_credentials(actor, rp_id);"

	## Session creation output matching `pf.Session.Created`.
	SessionCreated : { cookie : Str, csrf : Str }

	## Session error tag union matching `pf.Session.Error`.
	SessionError : [Unauthorized, StorageFailed, InvalidLifetime]

	## Host capabilities passed by an opted-in application:
	##   `{ perform!: Host.perform!, digest!: Security.digest!, create_session!: Session.create! }`
	Bridge : {
		perform! : Str, Str => Str,
		digest! : Str => Str,
		create_session! : Str, I64 => Try(SessionCreated, SessionError),
	}

	## Selects how `Passkeys` invokes the native `uzyn/passcay` verifier.
	Verifier : [NativeEffect, HelperBinary(Str)]

	## Per-relying-party passkey configuration.
	Config : {
		rp_id : Str,
		rp_name : Str,
		origins : List(Str),
		challenge_ttl_seconds : I64,
		session_ttl_seconds : I64,
		require_user_verification : Bool,
		strict_synced_sign_count : Bool,
		verifier : Verifier,
	}

	RegistrationOptions : {
		challenge : Str,
		rp_id : Str,
		rp_name : Str,
		user_id : Str,
		user_name : Str,
		user_display_name : Str,
		timeout_ms : I64,
		require_user_verification : Bool,
		pub_key_alg_ids : List(I64),
		exclude_credentials : List(Str),
	}

	RegistrationSubmission : {
		challenge : Str,
		attestation_object : Str,
		client_data_json : Str,
	}

	RegisteredCredential : {
		actor : Str,
		credential_id : Str,
		rp_id : Str,
		algorithm : I64,
		sign_count : I64,
		aaguid : Str,
		backup_eligible : Bool,
		backup_state : Bool,
		origin : Str,
	}

	AssertionOptions : {
		challenge : Str,
		rp_id : Str,
		timeout_ms : I64,
		require_user_verification : Bool,
		allow_credentials : List(Str),
	}

	AssertionSubmission : {
		challenge : Str,
		credential_id : Str,
		authenticator_data : Str,
		client_data_json : Str,
		signature : Str,
	}

	AssertionVerified : {
		actor : Str,
		credential_id : Str,
		sign_count : I64,
		recommended_sign_count : I64,
		backup_eligible : Bool,
		backup_state : Bool,
		sign_count_regressed : Bool,
		origin : Str,
		session : SessionCreated,
	}

	Credential : {
		credential_id : Str,
		actor : Str,
		rp_id : Str,
		algorithm : I64,
		sign_count : I64,
		aaguid : Str,
		backup_eligible : Bool,
		backup_state : Bool,
		created_at : I64,
		last_used_at : I64,
		sign_count_regressions : I64,
	}

	Error : [
		InvalidConfig(Str),
		InvalidInput(Str),
		InvalidOrExpiredChallenge,
		UnknownCredential,
		CredentialAlreadyRegistered,
		VerificationFailed(Str),
		VerifierUnavailable(Str),
		StorageFailed(Str),
		SessionFailed,
	]

	error_to_str : Error -> Str
	error_to_str = |err| match err {
		InvalidConfig(msg) => "invalid_config: ${msg}"
		InvalidInput(msg) => "invalid_input: ${msg}"
		InvalidOrExpiredChallenge => "invalid_or_expired_challenge"
		UnknownCredential => "unknown_credential"
		CredentialAlreadyRegistered => "credential_already_registered"
		VerificationFailed(msg) => "verification_failed: ${msg}"
		VerifierUnavailable(msg) => "verifier_unavailable: ${msg}"
		StorageFailed(msg) => "storage_failed: ${msg}"
		SessionFailed => "session_failed"
	}

	## Validate RP ID, allowed origins, challenge TTL, session TTL, and verifier settings.
	validate_config : Config -> Try({}, Error)
	validate_config = |config| {
		if config.rp_id.is_empty() {
			return Err(InvalidConfig("rp_id must not be empty"))
		}
		if config.rp_name.is_empty() {
			return Err(InvalidConfig("rp_name must not be empty"))
		}
		if config.origins.is_empty() {
			return Err(InvalidConfig("origins must contain at least one allowed origin"))
		}
		for origin in config.origins {
			if origin.is_empty() or origin.ends_with("/") {
				return Err(InvalidConfig("origin must not be empty or end with '/'"))
			}
			if !(origin.starts_with("https://") or origin.starts_with("http://")) {
				return Err(InvalidConfig("origin must start with https:// or http://"))
			}
		}
		if config.challenge_ttl_seconds <= 0 or config.challenge_ttl_seconds > 900 {
			return Err(InvalidConfig("challenge_ttl_seconds must be in 1..900"))
		}
		if config.session_ttl_seconds <= 0 or config.session_ttl_seconds > 2592000 {
			return Err(InvalidConfig("session_ttl_seconds must be in 1..2592000"))
		}
		match config.verifier {
			NativeEffect => Ok({})
			HelperBinary(path) => if path.is_empty() {
				Err(InvalidConfig("helper binary path must not be empty"))
			} else {
				Ok({})
			}
		}
	}

	## Encode raw bytes to unpadded RFC 4648 base64url.
	base64url_encode : List(U8) -> Str
	base64url_encode = |bytes| {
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
				.append(b64url_char(v // 262144))
				.append(b64url_char((v // 4096) % 64))
				.append(b64url_char((v // 64) % 64))
				.append(b64url_char(v % 64))
			$i = $i + 3
		}
		rem = n - $i
		if rem == 1 {
			b0 = byte_at(bytes, $i).to_u64()
			v = b0 * 65536
			$out = $out
				.append(b64url_char(v // 262144))
				.append(b64url_char((v // 4096) % 64))
		} else if rem == 2 {
			b0 = byte_at(bytes, $i).to_u64()
			b1 = byte_at(bytes, $i + 1).to_u64()
			v = (b0 * 65536) + (b1 * 256)
			$out = $out
				.append(b64url_char(v // 262144))
				.append(b64url_char((v // 4096) % 64))
				.append(b64url_char((v // 64) % 64))
		}
		Str.from_utf8_lossy($out)
	}

	## Decode an even-length hexadecimal string to bytes.
	hex_to_bytes : Str -> Try(List(U8), [InvalidHex])
	hex_to_bytes = |text| {
		raw = Str.to_utf8(text)
		n = List.len(raw)
		if n % 2 != 0 {
			return Err(InvalidHex)
		}
		var $out = List.with_capacity(n // 2)
		var $i = 0.U64
		while $i < n {
			hi = hex_nibble(byte_at(raw, $i))
			lo = hex_nibble(byte_at(raw, $i + 1))
			if hi < 0 or lo < 0 {
				return Err(InvalidHex)
			}
			$out = $out.append(((hi * 16) + lo).to_u8_wrap())
			$i = $i + 2
		}
		Ok($out)
	}

	## Start a WebAuthn registration ceremony for `actor`.
	begin_registration! : Bridge, Config, Str, Str => Try(RegistrationOptions, Error)
	begin_registration! = |bridge, config, actor, display_name| {
		validate_config(config)?
		if actor.is_empty() or actor.count_utf8_bytes() > 256 {
			return Err(InvalidInput("actor must be 1..256 UTF-8 bytes"))
		}
		effective_display = if display_name.is_empty() { actor } else { display_name }
		challenge = generate_challenge!(bridge, config.verifier)?
		_ = prune_challenges!(bridge)

		insert_reply = (bridge.perform!)(
			"db.exec",
			Json.to_str({
				sql: "INSERT INTO passkey_challenges(challenge,kind,actor,rp_id,expires) VALUES(:challenge,'register',:actor,:rp_id,unixepoch()+:ttl)",
				params: {
					challenge: challenge,
					actor: actor,
					rp_id: config.rp_id,
					ttl: config.challenge_ttl_seconds,
				},
			}),
		)
		if !insert_reply.starts_with("{\"ok\":") {
			return Err(StorageFailed(insert_reply))
		}

		existing = list_credential_ids!(bridge, actor, config.rp_id)?
		digest_hex = (bridge.digest!)(actor)
		user_bytes = hex_to_bytes(digest_hex) ? |_| StorageFailed("failed to decode actor digest")
		user_id = base64url_encode(user_bytes)

		Ok({
			challenge: challenge,
			rp_id: config.rp_id,
			rp_name: config.rp_name,
			user_id: user_id,
			user_name: actor,
			user_display_name: effective_display,
			timeout_ms: config.challenge_ttl_seconds * 1000,
			require_user_verification: config.require_user_verification,
			pub_key_alg_ids: [-7, -257, -8],
			exclude_credentials: existing,
		})
	}

	## Verify a WebAuthn registration response, atomically consume its single-use challenge,
	## and persist the verified COSE public key and backup/counter metadata.
	complete_registration! : Bridge, Config, RegistrationSubmission => Try(RegisteredCredential, Error)
	complete_registration! = |bridge, config, submission| {
		validate_config(config)?
		if submission.challenge.is_empty() or submission.attestation_object.is_empty() or submission.client_data_json.is_empty() {
			return Err(InvalidInput("challenge, attestation_object, and client_data_json are required"))
		}
		_ = prune_challenges!(bridge)
		actor = consume_challenge!(bridge, submission.challenge, "register", config.rp_id)?

		req_json = Json.to_str({
			attestation_object: submission.attestation_object,
			client_data_json: submission.client_data_json,
			expected_challenge: submission.challenge,
			allowed_origins: config.origins,
			rp_id: config.rp_id,
			require_user_verification: config.require_user_verification,
		})
		raw_ok = invoke_verifier!(bridge, config.verifier, "passkeys.verify_registration", req_json)?
		decoded : Try({ ok : VerifyRegOk }, _)
		decoded = Json.parse(raw_ok)
		verified = (decoded ? |_| VerificationFailed("malformed registration verifier reply")).ok

		be_int = if verified.backup_eligible { 1.I64 } else { 0.I64 }
		bs_int = if verified.backup_state { 1.I64 } else { 0.I64 }
		store_reply = (bridge.perform!)(
			"db.exec",
			Json.to_str({
				sql: "INSERT INTO passkey_credentials(credential_id,actor,rp_id,public_key,algorithm,sign_count,aaguid,backup_eligible,backup_state,created_at,last_used_at,sign_count_regressions) VALUES(:credential_id,:actor,:rp_id,:public_key,:algorithm,:sign_count,:aaguid,:backup_eligible,:backup_state,unixepoch(),unixepoch(),0)",
				params: {
					credential_id: verified.credential_id,
					actor: actor,
					rp_id: config.rp_id,
					public_key: verified.public_key,
					algorithm: verified.algorithm,
					sign_count: verified.sign_count,
					aaguid: verified.aaguid,
					backup_eligible: be_int,
					backup_state: bs_int,
				},
			}),
		)
		if !store_reply.starts_with("{\"ok\":") {
			if store_reply.contains("UNIQUE") or store_reply.contains("PRIMARY KEY") {
				return Err(CredentialAlreadyRegistered)
			}
			return Err(StorageFailed(store_reply))
		}

		Ok({
			actor: actor,
			credential_id: verified.credential_id,
			rp_id: config.rp_id,
			algorithm: verified.algorithm,
			sign_count: verified.sign_count,
			aaguid: verified.aaguid,
			backup_eligible: verified.backup_eligible,
			backup_state: verified.backup_state,
			origin: verified.origin,
		})
	}

	## Start a WebAuthn assertion (login) ceremony.
	## Pass an empty `actor` for discoverable/usernameless login, or a non-empty `actor` to scope `allow_credentials`.
	begin_assertion! : Bridge, Config, Str => Try(AssertionOptions, Error)
	begin_assertion! = |bridge, config, actor| {
		validate_config(config)?
		if actor.count_utf8_bytes() > 256 {
			return Err(InvalidInput("actor must be <= 256 UTF-8 bytes"))
		}
		challenge = generate_challenge!(bridge, config.verifier)?
		_ = prune_challenges!(bridge)

		insert_reply = (bridge.perform!)(
			"db.exec",
			Json.to_str({
				sql: "INSERT INTO passkey_challenges(challenge,kind,actor,rp_id,expires) VALUES(:challenge,'assert',:actor,:rp_id,unixepoch()+:ttl)",
				params: {
					challenge: challenge,
					actor: actor,
					rp_id: config.rp_id,
					ttl: config.challenge_ttl_seconds,
				},
			}),
		)
		if !insert_reply.starts_with("{\"ok\":") {
			return Err(StorageFailed(insert_reply))
		}

		allow = if actor.is_empty() {
			[]
		} else {
			list_credential_ids!(bridge, actor, config.rp_id)?
		}

		Ok({
			challenge: challenge,
			rp_id: config.rp_id,
			timeout_ms: config.challenge_ttl_seconds * 1000,
			require_user_verification: config.require_user_verification,
			allow_credentials: allow,
		})
	}

	## Verify a WebAuthn assertion response, atomically consume its single-use challenge,
	## update persisted counter/backup metadata, and issue a new `Session` cookie.
	complete_assertion! : Bridge, Config, AssertionSubmission => Try(AssertionVerified, Error)
	complete_assertion! = |bridge, config, submission| {
		validate_config(config)?
		if submission.challenge.is_empty()
			or submission.credential_id.is_empty()
			or submission.authenticator_data.is_empty()
			or submission.client_data_json.is_empty()
			or submission.signature.is_empty()
		{
			return Err(InvalidInput("challenge, credential_id, authenticator_data, client_data_json, and signature are required"))
		}
		_ = prune_challenges!(bridge)
		expected_actor = consume_challenge!(bridge, submission.challenge, "assert", config.rp_id)?

		stored = fetch_stored_credential!(bridge, submission.credential_id, config.rp_id)?
		if !expected_actor.is_empty() and stored.actor != expected_actor {
			return Err(VerificationFailed("credential does not belong to requested actor"))
		}

		stored_be = stored.backup_eligible != 0
		req_json = Json.to_str({
			authenticator_data: submission.authenticator_data,
			client_data_json: submission.client_data_json,
			signature: submission.signature,
			public_key: stored.public_key,
			expected_challenge: submission.challenge,
			allowed_origins: config.origins,
			rp_id: config.rp_id,
			known_sign_count: stored.sign_count,
			stored_backup_eligible: stored_be,
			require_user_verification: config.require_user_verification,
			strict_synced_sign_count: config.strict_synced_sign_count,
		})
		raw_ok = invoke_verifier!(bridge, config.verifier, "passkeys.verify_assertion", req_json)?
		decoded : Try({ ok : VerifyAssertOk }, _)
		decoded = Json.parse(raw_ok)
		verified = (decoded ? |_| VerificationFailed("malformed assertion verifier reply")).ok

		bs_int = if verified.backup_state { 1.I64 } else { 0.I64 }
		reg_inc = if verified.sign_count_regressed { 1.I64 } else { 0.I64 }
		update_reply = (bridge.perform!)(
			"db.exec",
			Json.to_str({
				sql: "UPDATE passkey_credentials SET sign_count=:sign_count, backup_state=:backup_state, last_used_at=unixepoch(), sign_count_regressions=sign_count_regressions+:reg_inc WHERE credential_id=:credential_id AND rp_id=:rp_id",
				params: {
					sign_count: verified.recommended_sign_count,
					backup_state: bs_int,
					reg_inc: reg_inc,
					credential_id: stored.credential_id,
					rp_id: config.rp_id,
				},
			}),
		)
		if !update_reply.starts_with("{\"ok\":") {
			return Err(StorageFailed(update_reply))
		}

		session = (bridge.create_session!)(stored.actor, config.session_ttl_seconds) ? |_| SessionFailed
		Ok({
			actor: stored.actor,
			credential_id: stored.credential_id,
			sign_count: verified.sign_count,
			recommended_sign_count: verified.recommended_sign_count,
			backup_eligible: verified.backup_eligible,
			backup_state: verified.backup_state,
			sign_count_regressed: verified.sign_count_regressed,
			origin: verified.origin,
			session: session,
		})
	}

	## List persisted passkey credentials for `(actor, rp_id)`.
	list_credentials! : Bridge, Str, Str => Try(List(Credential), Error)
	list_credentials! = |bridge, actor, rp_id| {
		raw = (bridge.perform!)(
			"db.query",
			Json.to_str({
				sql: "SELECT credential_id,actor,rp_id,algorithm,sign_count,aaguid,backup_eligible,backup_state,created_at,last_used_at,sign_count_regressions FROM passkey_credentials WHERE actor=:actor AND rp_id=:rp_id ORDER BY created_at ASC",
				params: { actor: actor, rp_id: rp_id },
			}),
		)
		if !raw.starts_with("{\"ok\":") {
			return Err(StorageFailed(raw))
		}
		decoded : Try({ ok : { rows : List(CredListRow) } }, _)
		decoded = Json.parse(raw)
		data = decoded ? |_| StorageFailed("failed to decode credentials")
		Ok(data.ok.rows.map(row_to_credential))
	}

	## Delete a persisted passkey credential owned by `(actor, rp_id)`.
	revoke_credential! : Bridge, Str, Str, Str => Try(Bool, Error)
	revoke_credential! = |bridge, actor, rp_id, credential_id| {
		raw = (bridge.perform!)(
			"db.exec",
			Json.to_str({
				sql: "DELETE FROM passkey_credentials WHERE credential_id=:credential_id AND actor=:actor AND rp_id=:rp_id",
				params: { credential_id: credential_id, actor: actor, rp_id: rp_id },
			}),
		)
		if !raw.starts_with("{\"ok\":") {
			return Err(StorageFailed(raw))
		}
		decoded : Try({ ok : { changes : I64 } }, _)
		decoded = Json.parse(raw)
		data = decoded ? |_| StorageFailed("failed to decode revoke result")
		Ok(data.ok.changes > 0)
	}

	## Prune expired WebAuthn challenges from SQLite.
	prune_challenges! : Bridge => Try({}, Error)
	prune_challenges! = |bridge| {
		raw = (bridge.perform!)("db.exec", "{\"sql\":\"DELETE FROM passkey_challenges WHERE expires<=unixepoch()\"}")
		if raw.starts_with("{\"ok\":") {
			Ok({})
		} else {
			Err(StorageFailed(raw))
		}
	}
}

VerifyRegOk : {
	credential_id : Str,
	public_key : Str,
	algorithm : I64,
	sign_count : I64,
	aaguid : Str,
	backup_eligible : Bool,
	backup_state : Bool,
	origin : Str,
}

VerifyAssertOk : {
	sign_count : I64,
	recommended_sign_count : I64,
	backup_eligible : Bool,
	backup_state : Bool,
	sign_count_regressed : Bool,
	origin : Str,
}

StoredCredRow : {
	credential_id : Str,
	actor : Str,
	rp_id : Str,
	public_key : Str,
	algorithm : I64,
	sign_count : I64,
	aaguid : Str,
	backup_eligible : I64,
	backup_state : I64,
	created_at : I64,
	last_used_at : I64,
	sign_count_regressions : I64,
}

CredListRow : {
	credential_id : Str,
	actor : Str,
	rp_id : Str,
	algorithm : I64,
	sign_count : I64,
	aaguid : Str,
	backup_eligible : I64,
	backup_state : I64,
	created_at : I64,
	last_used_at : I64,
	sign_count_regressions : I64,
}

CmdRunOk : {
	exit_code : I64,
	stdout : Str,
	stderr : Str,
}

byte_at : List(U8), U64 -> U8
byte_at = |bytes, idx| match bytes.get(idx) {
	Ok(b) => b
	Err(_) => 0.U8
}

b64url_char : U64 -> U8
b64url_char = |idx| {
	if idx < 26 {
		(65 + idx).to_u8_wrap()
	} else if idx < 52 {
		(97 + idx - 26).to_u8_wrap()
	} else if idx < 62 {
		(48 + idx - 52).to_u8_wrap()
	} else if idx == 62 {
		'-'
	} else {
		'_'
	}
}

hex_nibble : U8 -> I64
hex_nibble = |c| {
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

row_to_credential : CredListRow -> Passkeys.Credential
row_to_credential = |r| {
	credential_id: r.credential_id,
	actor: r.actor,
	rp_id: r.rp_id,
	algorithm: r.algorithm,
	sign_count: r.sign_count,
	aaguid: r.aaguid,
	backup_eligible: r.backup_eligible != 0,
	backup_state: r.backup_state != 0,
	created_at: r.created_at,
	last_used_at: r.last_used_at,
	sign_count_regressions: r.sign_count_regressions,
}

classify_verifier_error : Str -> Passkeys.Error
classify_verifier_error = |raw| {
	decoded : Try({ error : Str }, _)
	decoded = Json.parse(raw)
	msg = match decoded {
		Ok(e) => e.error
		Err(_) => raw
	}
	if msg.starts_with("unsupported_operation:") or msg.starts_with("challenge_failed:") or msg.starts_with("internal_error:") {
		VerifierUnavailable(msg)
	} else {
		VerificationFailed(msg)
	}
}

invoke_verifier! : Passkeys.Bridge, Passkeys.Verifier, Str, Str => Try(Str, Passkeys.Error)
invoke_verifier! = |bridge, verifier, operation, payload| match verifier {
	NativeEffect => {
		raw = (bridge.perform!)(operation, payload)
		if raw.starts_with("{\"ok\":") {
			Ok(raw)
		} else {
			Err(classify_verifier_error(raw))
		}
	}
	HelperBinary(bin_path) => {
		if bin_path.is_empty() {
			return Err(InvalidConfig("helper binary path must not be empty"))
		}
		cmd_payload = Json.to_str({
			program: bin_path,
			args: [operation],
			inherit_env: Bool.False,
			search_path: Bool.False,
			stdin: payload,
			timeout_ms: 5000.U64,
			max_stdout_bytes: 131072.U64,
			max_stderr_bytes: 16384.U64,
			truncate_output: Bool.False,
			encoding: "utf8",
		})
		cmd_raw = (bridge.perform!)("cmd.run", cmd_payload)
		if !cmd_raw.starts_with("{\"ok\":") {
			return Err(VerifierUnavailable(cmd_raw))
		}
		decoded : Try({ ok : CmdRunOk }, _)
		decoded = Json.parse(cmd_raw)
		res = (decoded ? |_| VerifierUnavailable("malformed cmd.run envelope")).ok
		if res.exit_code != 0 {
			return Err(VerifierUnavailable("passkeys helper exited with ${res.exit_code.to_str()}: ${res.stderr}"))
		}
		out = res.stdout.trim()
		if out.starts_with("{\"ok\":") {
			Ok(out)
		} else {
			Err(classify_verifier_error(out))
		}
	}
}

generate_challenge! : Passkeys.Bridge, Passkeys.Verifier => Try(Str, Passkeys.Error)
generate_challenge! = |bridge, verifier| {
	raw = invoke_verifier!(bridge, verifier, "passkeys.generate_challenge", "{}")?
	decoded : Try({ ok : { challenge : Str } }, _)
	decoded = Json.parse(raw)
	data = decoded ? |_| VerifierUnavailable("malformed challenge response")
	if data.ok.challenge.is_empty() {
		Err(VerifierUnavailable("verifier returned empty challenge"))
	} else {
		Ok(data.ok.challenge)
	}
}

consume_challenge! : Passkeys.Bridge, Str, Str, Str => Try(Str, Passkeys.Error)
consume_challenge! = |bridge, challenge, kind, rp_id| {
	raw = (bridge.perform!)(
		"db.exec",
		Json.to_str({
			sql: "DELETE FROM passkey_challenges WHERE challenge=:challenge AND kind=:kind AND rp_id=:rp_id AND expires>unixepoch() RETURNING actor",
			params: { challenge: challenge, kind: kind, rp_id: rp_id },
		}),
	)
	if !raw.starts_with("{\"ok\":") {
		return Err(StorageFailed(raw))
	}
	decoded : Try({ ok : { rows : List({ actor : Str }) } }, _)
	decoded = Json.parse(raw)
	data = decoded ? |_| StorageFailed("failed to decode consumed challenge")
	match data.ok.rows {
		[row] => Ok(row.actor)
		_ => Err(InvalidOrExpiredChallenge)
	}
}

list_credential_ids! : Passkeys.Bridge, Str, Str => Try(List(Str), Passkeys.Error)
list_credential_ids! = |bridge, actor, rp_id| {
	raw = (bridge.perform!)(
		"db.query",
		Json.to_str({
			sql: "SELECT credential_id FROM passkey_credentials WHERE actor=:actor AND rp_id=:rp_id ORDER BY created_at ASC",
			params: { actor: actor, rp_id: rp_id },
		}),
	)
	if !raw.starts_with("{\"ok\":") {
		return Err(StorageFailed(raw))
	}
	decoded : Try({ ok : { rows : List({ credential_id : Str }) } }, _)
	decoded = Json.parse(raw)
	data = decoded ? |_| StorageFailed("failed to decode credential ids")
	Ok(data.ok.rows.map(|r| r.credential_id))
}

fetch_stored_credential! : Passkeys.Bridge, Str, Str => Try(StoredCredRow, Passkeys.Error)
fetch_stored_credential! = |bridge, credential_id, rp_id| {
	raw = (bridge.perform!)(
		"db.query",
		Json.to_str({
			sql: "SELECT credential_id,actor,rp_id,public_key,algorithm,sign_count,aaguid,backup_eligible,backup_state,created_at,last_used_at,sign_count_regressions FROM passkey_credentials WHERE credential_id=:credential_id AND rp_id=:rp_id",
			params: { credential_id: credential_id, rp_id: rp_id },
		}),
	)
	if !raw.starts_with("{\"ok\":") {
		return Err(StorageFailed(raw))
	}
	decoded : Try({ ok : { rows : List(StoredCredRow) } }, _)
	decoded = Json.parse(raw)
	data = decoded ? |_| StorageFailed("failed to decode stored credential")
	match data.ok.rows {
		[row] => Ok(row)
		_ => Err(UnknownCredential)
	}
}

# Pure codec, validation, and error-classification unit tests.

expect Passkeys.base64url_encode([]) == ""
expect Passkeys.base64url_encode(Str.to_utf8("f")) == "Zg"
expect Passkeys.base64url_encode(Str.to_utf8("fo")) == "Zm8"
expect Passkeys.base64url_encode(Str.to_utf8("foo")) == "Zm9v"
expect Passkeys.base64url_encode([0, 1, 2, 254, 255]) == "AAEC_v8"
expect Passkeys.hex_to_bytes("000102feff") == Ok([0, 1, 2, 254, 255])
expect Passkeys.hex_to_bytes("abc") == Err(InvalidHex)
expect Passkeys.hex_to_bytes("zz") == Err(InvalidHex)

expect match Passkeys.validate_config({
	rp_id: "localhost",
	rp_name: "Test RP",
	origins: ["http://localhost:8080"],
	challenge_ttl_seconds: 120,
	session_ttl_seconds: 3600,
	require_user_verification: Bool.True,
	strict_synced_sign_count: Bool.False,
	verifier: NativeEffect,
}) {
	Ok({}) => Bool.True
	Err(_) => Bool.False
}

expect match Passkeys.validate_config({
	rp_id: "",
	rp_name: "Test RP",
	origins: ["http://localhost:8080"],
	challenge_ttl_seconds: 120,
	session_ttl_seconds: 3600,
	require_user_verification: Bool.True,
	strict_synced_sign_count: Bool.False,
	verifier: NativeEffect,
}) {
	Err(InvalidConfig(_)) => Bool.True
	_ => Bool.False
}

expect match Passkeys.validate_config({
	rp_id: "localhost",
	rp_name: "Test RP",
	origins: ["https://example.com/"],
	challenge_ttl_seconds: 120,
	session_ttl_seconds: 3600,
	require_user_verification: Bool.True,
	strict_synced_sign_count: Bool.False,
	verifier: NativeEffect,
}) {
	Err(InvalidConfig(_)) => Bool.True
	_ => Bool.False
}

expect match Passkeys.validate_config({
	rp_id: "localhost",
	rp_name: "Test RP",
	origins: ["https://example.com"],
	challenge_ttl_seconds: 0,
	session_ttl_seconds: 3600,
	require_user_verification: Bool.True,
	strict_synced_sign_count: Bool.False,
	verifier: NativeEffect,
}) {
	Err(InvalidConfig(_)) => Bool.True
	_ => Bool.False
}

expect match classify_verifier_error("{\"error\":\"unsupported_operation: unknown effect\"}") {
	VerifierUnavailable(_) => Bool.True
	_ => Bool.False
}

expect match classify_verifier_error("{\"error\":\"assertion_rejected: SignCountRegression\"}") {
	VerificationFailed(_) => Bool.True
	_ => Bool.False
}
