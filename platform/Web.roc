import Sse
import Host

Web := [].{
	Header : { name : Str, value : Str }
	Request : { method : Str, target : Str, headers : List(Header), body : List(U8) }
	Message : { status : U16, headers : List(Header), body : List(U8) }
	Response := [Buffered(Message), Events({ source : Sse.Source, headers : List(Header) }), File({ path : Str, headers : List(Header) })]

	reply : U16, List(Header), List(U8) -> Response
	reply = |status, headers, body| Buffered({ status, headers, body })

	stream : Sse.Source -> Response
	stream = |source| Events({
		source,
		headers: [
			{ name: "content-type", value: "text/event-stream; charset=utf-8" },
			{ name: "cache-control", value: "no-cache" },
		],
	})

	file : Str -> Response
	file = |path| File({ path, headers: [{ name: "content-disposition", value: "attachment" }, { name: "cache-control", value: "private, no-store" }] })

	with_header : Response, Str, Str -> Response
	with_header = |response, name, value| match response {
		Buffered(msg) => Buffered({ ..msg, headers: msg.headers.append({ name, value }) })
		Events(plan) => Events({ ..plan, headers: plan.headers.append({ name, value }) })
		File(plan) => File({ ..plan, headers: plan.headers.append({ name, value }) })
	}

	to_message! : Response => Message
	to_message! = |response| match response {
		Buffered(msg) => msg
		Events({ source, headers }) => {
			Host.stream!(source)
			{ status: 200, headers, body: [] }
		}
		File({ path, headers }) => {
			Host.file!(path)
			{ status: 200, headers, body: [] }
		}
	}

	bytes : U16, Str, List(U8) -> Response
	bytes = |status, content_type, body| Buffered({
		status,
		headers: [{ name: "content-type", value: content_type }],
		body,
	})

	text : U16, Str -> Response
	text = |status, body| bytes(status, "text/plain; charset=utf-8", body.to_utf8())

	html : U16, Str -> Response
	html = |status, body| bytes(status, "text/html; charset=utf-8", body.to_utf8())

	json : U16, Str -> Response
	json = |status, body| bytes(status, "application/json", body.to_utf8())

	redirect : Str -> Response
	redirect = |location| Buffered({ status: 303, headers: [{ name: "location", value: location }], body: [] })

	header : Request, Str -> Try(Str, [NotFound])
	header = |request, name| {
		field = request.headers.find_first(|item| item.name.caseless_ascii_equals(name)) ? |_| NotFound
		Ok(field.value)
	}
	stop_after! : Response, U8 => Response
	stop_after! = |response, code| {
		Host.stop!(code)
		response
	}
}
