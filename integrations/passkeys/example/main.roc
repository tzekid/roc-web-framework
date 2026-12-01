app [Context, program] {
	pf: platform "../../../platform/main.roc",
	passkeys: "../main.roc",
}

import pf.Effects
import pf.Host
import pf.Schema
import pf.Security
import pf.Session
import pf.Web
import passkeys.Passkeys
import "index.html" as index_html : Str

Context : {
	passkeys : Passkeys.Config,
}

program = { init!, respond!, shutdown! }

passkeys_bridge : Passkeys.Bridge
passkeys_bridge = {
	perform!: Host.perform!,
	digest!: Security.digest!,
	create_session!: Session.create!,
}

init! : () => Try(Context, [InitFailed(Str)])
init! = || {
	Schema.apply!("${Session.schema} ${Passkeys.schema}", "")?
	config = load_config!() ? |msg| InitFailed(msg)
	_ = Passkeys.validate_config(config) ? |e| InitFailed(Passkeys.error_to_str(e))
	Ok({ passkeys: config })
}

respond! : Web.Request, Context => Try(Web.Response, [RequestFailed(Str)])
respond! = |request, ctx| {
	path = strip_query(request.target)
	match (request.method, path) {
		("GET", "/") => Ok(Web.html(200, index_html))
		("GET", "/health") => Ok(Web.text(200, "ok"))
		("POST", "/passkeys/register/begin") => Ok(handle_register_begin!(request, ctx))
		("POST", "/passkeys/register/complete") => Ok(handle_register_complete!(request, ctx))
		("POST", "/passkeys/login/begin") => Ok(handle_login_begin!(request, ctx))
		("POST", "/passkeys/login/complete") => Ok(handle_login_complete!(request, ctx))
		("GET", "/api/me") => Ok(handle_me!(request))
		("GET", "/api/credentials") => Ok(handle_credentials!(request, ctx))
		("POST", "/logout") => Ok(handle_logout!(request))
		_ => Ok(Web.json(404, Json.to_str({ error: "not_found" })))
	}
}

shutdown! : Context => {}
shutdown! = |_ctx| {}

env_or! : Str, Str => Str
env_or! = |name, fallback| match Effects.env_get!(name) {
	Ok(Some(v)) if !v.is_empty() => v
	_ => fallback
}

parse_origins : Str -> List(Str)
parse_origins = |raw| {
	var $out = []
	for item in raw.split_on(",") {
		trimmed = item.trim()
		if !trimmed.is_empty() {
			$out = $out.append(trimmed)
		}
	}
	$out
}

parse_bool_flag : Str, Bool -> Bool
parse_bool_flag = |raw, fallback| {
	v = raw.trim()
	if v == "1" or v == "true" or v == "TRUE" {
		Bool.True
	} else if v == "0" or v == "false" or v == "FALSE" {
		Bool.False
	} else {
		fallback
	}
}

load_config! : () => Try(Passkeys.Config, Str)
load_config! = || {
	rp_id = env_or!("PASSKEY_RP_ID", "localhost")
	rp_name = env_or!("PASSKEY_RP_NAME", "Roc Passkeys Demo")
	origins_raw = env_or!("PASSKEY_ORIGINS", "http://localhost:8080")
	origins = parse_origins(origins_raw)

	ttl_str = env_or!("PASSKEY_CHALLENGE_TTL", "300")
	challenge_ttl = I64.from_str(ttl_str) ? |_| "invalid PASSKEY_CHALLENGE_TTL"

	session_ttl_str = env_or!("PASSKEY_SESSION_TTL", "3600")
	session_ttl = I64.from_str(session_ttl_str) ? |_| "invalid PASSKEY_SESSION_TTL"

	uv_raw = env_or!("PASSKEY_REQUIRE_UV", "true")
	require_uv = parse_bool_flag(uv_raw, Bool.True)

	strict_raw = env_or!("PASSKEY_STRICT_SYNCED_COUNTER", "false")
	strict_synced = parse_bool_flag(strict_raw, Bool.False)

	verifier = match Effects.env_get!("PASSKEY_VERIFIER_BIN") {
		Ok(Some(path)) if !path.is_empty() => HelperBinary(path)
		_ => NativeEffect
	}

	Ok({
		rp_id: rp_id,
		rp_name: rp_name,
		origins: origins,
		challenge_ttl_seconds: challenge_ttl,
		session_ttl_seconds: session_ttl,
		require_user_verification: require_uv,
		strict_synced_sign_count: strict_synced,
		verifier: verifier,
	})
}

strip_query : Str -> Str
strip_query = |target| match Str.split_first(target, "?") {
	Ok({ before, after: _ }) => before
	Err(_) => target
}

body_text : Web.Request -> Try(Str, Str)
body_text = |req| match Str.from_utf8(req.body) {
	Ok(t) => Ok(t)
	Err(_) => Err("request body must be valid UTF-8")
}

passkeys_error_response : Passkeys.Error -> Web.Response
passkeys_error_response = |err| {
	status = match err {
		InvalidConfig(_) => 500
		InvalidInput(_) => 400
		InvalidOrExpiredChallenge => 401
		UnknownCredential => 401
		CredentialAlreadyRegistered => 409
		VerificationFailed(_) => 401
		VerifierUnavailable(_) => 503
		StorageFailed(_) => 500
		SessionFailed => 500
	}
	Web.json(status, Json.to_str({ error: Passkeys.error_to_str(err) }))
}

handle_register_begin! : Web.Request, Context => Web.Response
handle_register_begin! = |req, ctx| {
	text = match body_text(req) {
		Ok(t) => t
		Err(msg) => return Web.json(400, Json.to_str({ error: msg }))
	}
	decoded : Try({ actor : Str, display_name : Str }, _)
	decoded = Json.parse(text)
	payload = match decoded {
		Ok(p) => p
		Err(_) => return Web.json(400, Json.to_str({ error: "expected JSON { actor, display_name }" }))
	}
	match Passkeys.begin_registration!(passkeys_bridge, ctx.passkeys, payload.actor, payload.display_name) {
		Ok(opts) => Web.json(200, Json.to_str(opts))
		Err(err) => passkeys_error_response(err)
	}
}

handle_register_complete! : Web.Request, Context => Web.Response
handle_register_complete! = |req, ctx| {
	text = match body_text(req) {
		Ok(t) => t
		Err(msg) => return Web.json(400, Json.to_str({ error: msg }))
	}
	decoded : Try(Passkeys.RegistrationSubmission, _)
	decoded = Json.parse(text)
	sub = match decoded {
		Ok(s) => s
		Err(_) => return Web.json(400, Json.to_str({ error: "expected JSON { challenge, attestation_object, client_data_json }" }))
	}
	match Passkeys.complete_registration!(passkeys_bridge, ctx.passkeys, sub) {
		Ok(cred) => Web.json(201, Json.to_str(cred))
		Err(err) => passkeys_error_response(err)
	}
}

handle_login_begin! : Web.Request, Context => Web.Response
handle_login_begin! = |req, ctx| {
	text = match body_text(req) {
		Ok(t) => t
		Err(msg) => return Web.json(400, Json.to_str({ error: msg }))
	}
	decoded : Try({ actor : Str }, _)
	decoded = Json.parse(text)
	actor = match decoded {
		Ok(p) => p.actor
		Err(_) => ""
	}
	match Passkeys.begin_assertion!(passkeys_bridge, ctx.passkeys, actor) {
		Ok(opts) => Web.json(200, Json.to_str(opts))
		Err(err) => passkeys_error_response(err)
	}
}

handle_login_complete! : Web.Request, Context => Web.Response
handle_login_complete! = |req, ctx| {
	text = match body_text(req) {
		Ok(t) => t
		Err(msg) => return Web.json(400, Json.to_str({ error: msg }))
	}
	decoded : Try(Passkeys.AssertionSubmission, _)
	decoded = Json.parse(text)
	sub = match decoded {
		Ok(s) => s
		Err(_) => return Web.json(400, Json.to_str({ error: "expected JSON { challenge, credential_id, authenticator_data, client_data_json, signature }" }))
	}
	match Passkeys.complete_assertion!(passkeys_bridge, ctx.passkeys, sub) {
		Ok(verified) => {
			body = Json.to_str({
				actor: verified.actor,
				credential_id: verified.credential_id,
				sign_count: verified.sign_count,
				recommended_sign_count: verified.recommended_sign_count,
				backup_eligible: verified.backup_eligible,
				backup_state: verified.backup_state,
				sign_count_regressed: verified.sign_count_regressed,
				origin: verified.origin,
				csrf: verified.session.csrf,
			})
			Web.with_header(Web.json(200, body), "set-cookie", verified.session.cookie)
		}
		Err(err) => passkeys_error_response(err)
	}
}

handle_me! : Web.Request => Web.Response
handle_me! = |req| match Session.lookup!(req) {
	Ok(identity) => Web.json(200, Json.to_str({ actor: identity.actor, csrf: identity.csrf }))
	Err(_) => Web.json(401, Json.to_str({ error: "unauthorized" }))
}

handle_credentials! : Web.Request, Context => Web.Response
handle_credentials! = |req, ctx| match Session.lookup!(req) {
	Err(_) => Web.json(401, Json.to_str({ error: "unauthorized" }))
	Ok(identity) => match Passkeys.list_credentials!(passkeys_bridge, identity.actor, ctx.passkeys.rp_id) {
		Ok(creds) => Web.json(200, Json.to_str({ credentials: creds }))
		Err(err) => passkeys_error_response(err)
	}
}

handle_logout! : Web.Request => Web.Response
handle_logout! = |req| {
	identity = match Session.lookup!(req) {
		Ok(id) => id
		Err(_) => return Web.json(401, Json.to_str({ error: "unauthorized" }))
	}
	csrf = match Web.header(req, "x-csrf-token") {
		Ok(token) => token
		Err(_) => return Web.json(403, Json.to_str({ error: "missing_csrf" }))
	}
	match Session.check_form!(identity, csrf) {
		Ok({}) => {}
		Err(_) => return Web.json(403, Json.to_str({ error: "invalid_csrf" }))
	}
	match Session.revoke!(req) {
		Ok(cleared_cookie) => Web.with_header(Web.json(200, Json.to_str({ ok: Bool.True })), "set-cookie", cleared_cookie)
		Err(_) => Web.json(500, Json.to_str({ error: "logout_failed" }))
	}
}

expect parse_origins("http://localhost:8080, https://app.example ,") == ["http://localhost:8080", "https://app.example"]
expect strip_query("/api/me?foo=1") == "/api/me"
expect strip_query("/api/me") == "/api/me"
expect parse_bool_flag("false", Bool.True) == Bool.False
expect parse_bool_flag("1", Bool.False) == Bool.True
