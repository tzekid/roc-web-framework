app [Context, program] { pf: platform "../../../platform/main.roc" }
import pf.Web
import pf.Host
import pf.Settings
Context : {}

program = { init!, respond!, shutdown! }

init! : () => Try(Context, [InitFailed(Str)])
init! = || {
	cfg = Settings.defaults
	Settings.configure!({ ..cfg, port: 0, jobs: 4 })?
	Ok({})
}

respond! : Web.Request, Context => Try(Web.Response, [RequestFailed(Str)])
respond! = |req, _ctx| if req.target == "/stop" {
	Ok(Web.stop_after!(Web.text(200, "complete"), 7))
} else {
	Ok(Web.text(200, "ready"))
}

shutdown! : Context => {}
shutdown! = |_ctx| Host.log!("application shutdown")
