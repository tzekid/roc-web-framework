app [Context, program] { pf: platform "../../../platform/main.roc" }
import pf.Web
import pf.Session
import pf.Schema
Context : {}

program = { init!, respond!, shutdown! }

init! : () => Try(Context, [InitFailed(Str)])
init! = || {
	Schema.apply!(Session.schema, "")?
	Ok({})
}

respond! : Web.Request, Context => Try(Web.Response, [RequestFailed(Str)])
respond! = |request, _context| {
	if request.method == "POST" and request.target == "/login" {
		created = Session.create!("user", 600) ? |_| RequestFailed("create")
		return Ok(Web.with_header(Web.text(201, created.csrf), "set-cookie", created.cookie))
	}
	identity = match Session.lookup!(request) {
		Ok(id) => id
		Err(_) => return Ok(Web.text(401, "sign in"))
	}
	if request.method == "GET" {
		return Ok(Web.text(200, identity.actor))
	}
	match Session.check_form!(identity, Web.header(request, "x-csrf-token") ?? "") {
		Ok({}) => {}
		Err(_) => return Ok(Web.text(403, "form token required"))
	}
	cleared = Session.revoke!(request) ? |_| RequestFailed("revoke")
	Ok(Web.with_header(Web.text(200, "signed out"), "set-cookie", cleared))
}

shutdown! : Context => {}
shutdown! = |_context| {}
