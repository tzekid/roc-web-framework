Web := [].{
	Header : { name : Str, value : Str }
	Request : { method : Str, target : Str, headers : List(Header), body : List(U8) }
	Response : { status : U16, headers : List(Header), body : List(U8) }

	bytes : U16, Str, List(U8) -> Response
	bytes = |status, content_type, body| {
		status,
		headers: [{ name: "content-type", value: content_type }],
		body,
	}

	text : U16, Str -> Response
	text = |status, body| bytes(status, "text/plain; charset=utf-8", body.to_utf8())

	html : U16, Str -> Response
	html = |status, body| bytes(status, "text/html; charset=utf-8", body.to_utf8())

	json : U16, Str -> Response
	json = |status, body| bytes(status, "application/json", body.to_utf8())

	redirect : Str -> Response
	redirect = |location| { status: 303, headers: [{ name: "location", value: location }], body: [] }

	header : Request, Str -> Try(Str, [NotFound])
	header = |request, name| {
		field = request.headers.find_first(|item| item.name.caseless_ascii_equals(name)) ? |_| NotFound
		Ok(field.value)
	}
}
