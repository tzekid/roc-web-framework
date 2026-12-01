app [Context, program] { pf: platform "../../platform/main.roc" }
import pf.Web
import pf.Sse
Context : {}

program = { init!, respond!, shutdown! }

init! : () => Try(Context, [InitFailed(Str)])
init! = || Ok({})

respond! : Web.Request, Context => Try(Web.Response, [RequestFailed(Str)])
respond! = |req, _ctx| match req.target {
	"/events" => Ok(Web.stream(Sse.unfold!(Bool.False, park!)))
	"/" => Ok(Web.text(200, "ok"))
	_ => Ok(Web.text(404, "Not found"))
}

park! : Bool => Try(Sse.Step(Bool), [Failed])
park! = |opened| if opened {
	Ok(Wait({ state: Bool.True, wake: After(3600000) }))
} else {
	Ok(Emit({ event: Sse.Event.data("ready"), state: Bool.True, wake: After(3600000) }))
}

shutdown! : Context => {}
shutdown! = |_ctx| {}
