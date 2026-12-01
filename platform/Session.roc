import Web
import Host
import Security
Session := [].{

	## Include this SQL in the application's declared schema when enabling sessions.
	schema : Str
	schema = "CREATE TABLE web_sessions(token_hash TEXT PRIMARY KEY, actor TEXT NOT NULL, csrf TEXT NOT NULL, expires INTEGER NOT NULL) STRICT; CREATE INDEX web_sessions_expiry ON web_sessions(expires);"
	Identity : { actor : Str, csrf : Str }
	Created : { cookie : Str, csrf : Str }
	Error : [Unauthorized, StorageFailed, InvalidLifetime]

	## Call after authenticating the actor. The session cookie is restricted to HTTPS.
	create! : Str, I64 => Try(Created, Error)
	create! = |actor, ttl| {
		if actor.is_empty() or ttl <= 0 or ttl > 2592000 {
			return Err(InvalidLifetime)
		}
		token = Security.token!()
		csrf = Security.token!()
		hash = Security.digest!(token)
		reply = Host.perform!("db.exec", Json.to_str({ sql: "INSERT INTO web_sessions(token_hash,actor,csrf,expires) VALUES(:hash,:actor,:csrf,unixepoch()+:ttl)", params: { hash, actor, csrf, ttl } }))
		if !reply.starts_with("{\"ok\":") {
			return Err(StorageFailed)
		}
		Ok({ cookie: "__Host-session=${token}; Path=/; Max-Age=${ttl.to_str()}; Secure; HttpOnly; SameSite=Lax", csrf })
	}

	lookup! : Web.Request => Try(Identity, Error)
	lookup! = |req| {
		token = token_for(req)?
		hash = Security.digest!(token)
		raw = Host.perform!("db.query", Json.to_str({ sql: "SELECT actor,csrf FROM web_sessions WHERE token_hash=:hash AND expires>unixepoch()", params: { hash: hash } }))
		decoded : Try({ ok : { rows : List(Identity) } }, _)
		decoded = Json.parse(raw)
		data = decoded ? |_| StorageFailed
		match data.ok.rows {
			[user] => Ok(user)
			_ => Err(Unauthorized)
		}
	}
	check_form! : Identity, Str => Try({}, Error)
	check_form! = |identity, submitted| if Security.matches!(identity.csrf, submitted) {
		Ok({})
	} else {
		Err(Unauthorized)
	}
	revoke! : Web.Request => Try(Str, Error)
	revoke! = |req| {
		token = token_for(req)?
		hash = Security.digest!(token)
		raw = Host.perform!("db.exec", Json.to_str({ sql: "DELETE FROM web_sessions WHERE token_hash=:hash", params: { hash: hash } }))
		if raw.starts_with("{\"ok\":") {
			Ok("__Host-session=; Path=/; Max-Age=0; Secure; HttpOnly; SameSite=Lax")
		} else {
			Err(StorageFailed)
		}
	}
	prune! : () => Try({}, Error)
	prune! = || {
		raw = Host.perform!("db.exec", "{\"sql\":\"DELETE FROM web_sessions WHERE expires<=unixepoch()\"}")
		if raw.starts_with("{\"ok\":") {
			Ok({})
		} else {
			Err(StorageFailed)
		}
	}
}

token_for : Web.Request -> Try(Str, Session.Error)
token_for = |req| {
	var $values = []
	for header in req.headers {
		if header.name.caseless_ascii_equals("cookie") {
			for item in header.value.split_on(";") {
				part = item.trim()
				if part.starts_with("__Host-session=") {
					$values = $values.append(part.drop_prefix("__Host-session="))
				}
			}
		}
	}
	match $values {
		[token] if token.count_utf8_bytes() == 32 => Ok(token)
		_ => Err(Unauthorized)
	}
}
