app [Context, program] { pf: platform "../../platform/main.roc" }
import pf.Web

Context : Str

program = { init!, respond!, shutdown! }

init! : () => Try(Context, [InitFailed(Str)])
init! = || Ok("Hello from Roc!")

respond! : Web.Request, Context => Try(Web.Response, [RequestFailed(Str)])
respond! = |request, greeting| Ok(
	match (request.method, request.target) {
		("GET", "/") => Web.text(200, greeting)
		("POST", "/echo") => Web.bytes(200, "application/octet-stream", request.body)
		_ => Web.text(404, "Not found")
	},
)

shutdown! : Context => {}
shutdown! = |_context| {}
