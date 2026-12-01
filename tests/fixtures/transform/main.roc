app [Context, program] { pf: platform "../../../platform/main.roc" }
import pf.Web
import generated/Database
Context : {}

program = { init!, respond!, shutdown! }

init! : () => Try(Context, [InitFailed(Str)])
init! = || {
	Database.open!()?
	Ok({})
}

respond! : Web.Request, Context => Try(Web.Response, [RequestFailed(Str)])
respond! = |_req, _ctx| Ok(Web.text(200, "ready"))

shutdown! : Context => {}
shutdown! = |_ctx| {}
