app [Context, program] { pf: platform "../../platform/main.roc" }
import pf.Web
import pf.Sse

Context : {}

program = { init!, respond!, shutdown! }

init! : () => Try(Context, [InitFailed(Str)])
init! = || Ok({})

respond! : Web.Request, Context => Try(Web.Response, [RequestFailed(Str)])
respond! = |req, _context| match req.target {
	"/events" => Ok(Web.stream(Sse.unfold!(0.U64, tick!)))
	_ => Ok(Web.text(404, "Not found"))
}

tick! : U64 => Try(Sse.Step(U64), [Failed])
tick! = |n| {
	if n == 3 {
		Ok(End)
	} else {
		Ok(Emit({ event: Sse.Event.data(n.to_str()), state: n + 1, wake: After(10) }))
	}
}

shutdown! : Context => {}
shutdown! = |_context| {}
